"""
System/integration health aggregation (task B1.4, planning/dashboard-
implementation-task-breakdown.md) - the Integrations screen's real backend
support. Reports what's ACTUALLY reachable/configured right now, never a
fabricated "all green" status - same "never fabricate data" discipline
every other real client in this codebase follows (see storage_health.py's
own module docstring for the precedent).

Every check here is answerable from this process's own local environment
(env vars, a local `systemctl` call) or a credential ALREADY provisioned
for something else - confirmed via research before writing this, not
assumed:
  - `airdr-m2.service` and `airdr-flask.service` (this process itself) both
    run on the SAME host (`airdr-detect`) as this Flask app -
    ansible-devops-staff's `wire_pathpredict_m2_into_airdr_flask.yml`
    confirms this - so checking the M2 service is a plain local syscall,
    never SSH.
  - OpenSearch reachability reuses `STORAGE_HEALTH_OPENSEARCH_*` (the
    storage-health panel's own credential): its `indices_monitor`/
    `cluster_monitor` scope is sufficient for `_cluster/health` too - no
    separate credential provisioned for the same cluster.
  - `VIRUSTOTAL_API_KEY` presence and `PATHPREDICT_OPENSEARCH_HOST`
    presence are plain env-var checks - the same two variables
    `run_irdp.py`'s own wiring already depends on.

This is the one B1.x screen that needed no new credential at all.
"""

from __future__ import annotations

import logging
import os
import subprocess
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

log = logging.getLogger(__name__)


class SystemHealthReader(ABC):
    """Abstract system/integration health check. One ABC, one real
    implementation, one null - mirroring every other real-client ABC in
    this codebase (StorageHealthReader, ThreatIntelClient, etc.)."""

    @abstractmethod
    def get_system_health(self) -> Dict[str, Any]:
        """Returns a dict of component name -> status string. Must never
        raise for an ordinary "can't check this" failure - a single
        component degrades to "unknown"/"unreachable", same never-raise
        discipline every other real client here follows."""


class NullSystemHealthReader(SystemHealthReader):
    """Real no-op - every component reported unknown except this process
    itself (trivially true: it answered). The live default until this
    reads real local/OpenSearch state."""

    def get_system_health(self) -> Dict[str, Any]:
        return {
            "opensearch": "unknown",
            "airdr_m2_service": "unknown",
            "airdr_flask_service": "active",
            "virustotal_api_key_configured": False,
            "pathpredict_wired": False,
        }


def _systemctl_is_active(service: str) -> str:
    # Local-only (see module docstring) - never SSH. Never raises: a
    # missing systemctl binary (local dev, a non-systemd container) or any
    # subprocess failure degrades to "unknown", never fabricated.
    try:
        result = subprocess.run(
            ["systemctl", "is-active", service],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    status = result.stdout.strip()
    return status if status else "unknown"


class LocalSystemHealthReader(SystemHealthReader):
    """Real implementation."""

    def __init__(
        self,
        opensearch_host: Optional[str] = None,
        opensearch_username: Optional[str] = None,
        opensearch_password: Optional[str] = None,
        opensearch_port: int = 9200,
        verify_ssl: bool = False,
        timeout: float = 5.0,
        m2_service: str = "airdr-m2.service",
    ) -> None:
        self._has_opensearch = bool(opensearch_host and opensearch_username and opensearch_password)
        self.opensearch_host = opensearch_host
        self.opensearch_port = opensearch_port
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.m2_service = m2_service
        if self._has_opensearch:
            import requests  # lazy import - see host_controller.py's own convention

            self._session = requests.Session()
            self._session.auth = (opensearch_username, opensearch_password)
            self._session.verify = verify_ssl

    def _opensearch_status(self) -> str:
        if not self._has_opensearch:
            return "unknown"
        import requests  # lazy import

        try:
            resp = self._session.get(
                f"https://{self.opensearch_host}:{self.opensearch_port}/_cluster/health",
                timeout=self.timeout,
            )
        except requests.exceptions.RequestException:
            log.warning("System-health OpenSearch check failed against %s:%s", self.opensearch_host, self.opensearch_port)
            return "unreachable"
        if resp.status_code >= 400:
            return "unreachable"
        try:
            return str(resp.json().get("status", "unknown"))
        except (ValueError, AttributeError):
            return "unknown"

    def get_system_health(self) -> Dict[str, Any]:
        return {
            "opensearch": self._opensearch_status(),
            "airdr_m2_service": _systemctl_is_active(self.m2_service),
            # Trivially true: this Flask process is the one answering this
            # very request - checking its own systemd unit status would be
            # redundant (and misleading if run via `python -m backend.app`
            # outside systemd, e.g. local dev/tests, where the unit
            # genuinely isn't "active" despite the process plainly running).
            "airdr_flask_service": "active",
            "virustotal_api_key_configured": bool(os.environ.get("VIRUSTOTAL_API_KEY")),
            "pathpredict_wired": bool(os.environ.get("PATHPREDICT_OPENSEARCH_HOST")),
        }
