"""
Storage-health monitoring (SDD §9.3 Capacity Design's own "Storage
monitoring: Warn at 70%, critical at 85%... Dashboard health panel shows
OpenSearch storage status" requirement) - real gap found during the
capacity/load test, 2026-10-22 (planning/capacity-load-test-spec.md): no
backend support for this existed at all.

Scoped to this project's own `ai-rdr-*` index footprint specifically, not
the whole shared indexer - the SDD's own §9.3 table enumerates exactly the
ai-rdr-* record types ("raw Wazuh logs, normalized events, ML detections,
threat-intel cache, response audit logs, and incident cases") as the 50 GB
allocation this is about; the indexer also hosts Wazuh's own unrelated
wazuh-alerts-*/wazuh-monitoring-* data and (on shared infrastructure)
fleet-siem's own data, neither of which counts against THIS project's own
storage budget.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

log = logging.getLogger(__name__)

# SDD §9.3's own literal table values - "Total OpenSearch storage: 50 GB
# maximum for prototype testing" / "Storage monitoring: Warn at 70%,
# critical at 85%". Not tunable-by-design constants invented here; lifted
# directly from the spec.
TARGET_BYTES = 50 * 1024**3
WARN_PCT = 0.70
CRITICAL_PCT = 0.85


def _status_for(percent_used: Optional[float]) -> str:
    if percent_used is None:
        return "unknown"
    if percent_used >= CRITICAL_PCT:
        return "critical"
    if percent_used >= WARN_PCT:
        return "warning"
    return "ok"


def _unknown_result() -> Dict[str, Any]:
    # Never fabricates a plausible-looking percentage when the real number
    # isn't available - matches this project's own "never fabricate data"
    # discipline (see backend/app.py's dashboard_summary() docstring).
    return {"used_bytes": None, "target_bytes": TARGET_BYTES, "percent_used": None, "status": "unknown"}


class StorageHealthReader(ABC):
    """Abstract storage-health check, mirroring every other real-client ABC
    in this codebase (ThreatIntelClient, HostController, etc.): one ABC,
    one real implementation, one fake for tests."""

    @abstractmethod
    def get_storage_health(self) -> Dict[str, Any]:
        """Returns {"used_bytes": int|None, "target_bytes": int,
        "percent_used": float|None, "status": "ok"|"warning"|"critical"|
        "unknown"}. Must never raise for an ordinary "can't reach the
        indexer" failure - same never-raise discipline every other real
        client here follows - only for a genuine programming error."""


class NullStorageHealthReader(StorageHealthReader):
    """Real, no-op implementation - the live default for as long as
    STORAGE_HEALTH_OPENSEARCH_* isn't configured."""

    def get_storage_health(self) -> Dict[str, Any]:
        return _unknown_result()


class OpenSearchStorageHealthReader(StorageHealthReader):
    """Real implementation - sums `store.size` across every live `ai-rdr-*`
    index via `_cat/indices` (the exact same real-data query this
    project's own capacity/load test used) against a dedicated, narrowly-
    scoped credential (`storage_health_role`: the `indices_monitor` action
    group on `ai-rdr-*` plus the cluster-level `cluster_monitor` action
    group - no document read/write access at all; see
    `ansible-devops-staff`'s `setup_airdr_storage_health_credential.yml`
    for the real role definition, confirmed live against this project's
    own cluster, not guessed - a bare `indices:monitor/stats` action
    string alone 403s this exact endpoint).

    Never raises for an ordinary failure (connection error, timeout,
    non-2xx, unparseable body) - degrades to `status="unknown"`, same
    never-raise discipline every other real client in this codebase
    follows.
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 9200,
        index_pattern: str = "ai-rdr-*",
        verify_ssl: bool = False,
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.index_pattern = index_pattern
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        # Real perf convention every other OpenSearch-backed store in this
        # codebase already follows (backend-wide latency audit,
        # 2026-10-15): one long-lived Session for connection reuse, not a
        # fresh TCP+TLS connection per call.
        import requests  # lazy import - see host_controller.py's own convention

        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify_ssl

    def get_storage_health(self) -> Dict[str, Any]:
        import requests  # lazy import - see host_controller.py's own convention

        try:
            resp = self._session.get(
                f"https://{self.host}:{self.port}/_cat/indices/{self.index_pattern}",
                params={"bytes": "b", "format": "json", "h": "store.size"},
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout:
            log.warning("Storage-health query timed out against %s:%s", self.host, self.port)
            return _unknown_result()
        except requests.exceptions.RequestException:
            log.warning("Storage-health query failed against %s:%s", self.host, self.port)
            return _unknown_result()

        if resp.status_code >= 400:
            log.warning("Storage-health query returned HTTP %d", resp.status_code)
            return _unknown_result()

        try:
            rows = resp.json()
            used_bytes = sum(int(row["store.size"]) for row in rows)
        except (ValueError, KeyError, TypeError):
            log.warning("Storage-health query returned an unparseable body")
            return _unknown_result()

        percent_used = used_bytes / TARGET_BYTES
        status = _status_for(percent_used)
        if status in ("warning", "critical"):
            log.warning(
                "Storage usage at %.1f%% of the %d-byte target (status=%s)",
                percent_used * 100,
                TARGET_BYTES,
                status,
            )
        return {
            "used_bytes": used_bytes,
            "target_bytes": TARGET_BYTES,
            "percent_used": percent_used,
            "status": status,
        }
