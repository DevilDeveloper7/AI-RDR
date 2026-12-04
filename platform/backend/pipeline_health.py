"""Live status of the components the detection pipeline actually runs on
(2026-12-04).

The Integrations screen used to list the pre-redesign stack (VirusTotal,
IRDP's OpenSearch polling, Wazuh). Since the Falco -> Kafka -> Faust
redesign (Nov 2026) and the fast local containment work (Dec 2026) the
live path is:

    airdr-target  Falco (file output) -> forwarder -> Falcosidekick
                  fast local watcher (cgroup quarantine + BPF) -> ARM
    airdr-kafka   Kafka broker (falco-events, detections)
    airdr-ml      Faust windows -> ML v5 scoring -> M4 threat intel
    airdr-detect  ARM + risk fusion API + this dashboard
    airdr-siem    OpenSearch (Wazuh indexer, reused as the store only)

Each check here answers from something this process can really see:

- Kafka: the broker port can't be probed from here (its UFW admits only
  airdr-target and airdr-ml), so: VM up via SSH, broker "active" when the
  detection pipeline is fresh (detections only arrive through Kafka).
- M4: its own unauthenticated `GET /health` (mode MOCK/live, abuse.ch key
  set/missing). airdr-ml's UFW allows 5004 from airdr-detect only.
- Detection pipeline: the age of the newest ML detection in the detection
  store - the end-to-end proof that Falco, Kafka, Faust and the model are
  all producing. Stale means something upstream stopped; it does not say
  which part.
- Fast local watcher: whether ARM accepts its freeze reports
  (LOCAL_FAST_FREEZE_ENABLED) and when the last one arrived. The watcher
  only reports on a trip, so "no recent report" is normal and not a fault.

Every check degrades to "unknown"/"unreachable" and never raises.
"""

from __future__ import annotations

import os
import socket
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

# Matches the pipeline health check's own staleness alert (ansible
# check_airdr_pipeline_health, !172): 15 minutes without a new detection.
DETECTION_STALE_AFTER_SECONDS = 15 * 60

RETIRED_COMPONENTS: List[Dict[str, str]] = [
    {
        "name": "Wazuh manager, agent and dashboard",
        "retired": "2026-11-18",
        "note": "Replaced by Falco on airdr-target. Services stopped, not removed; "
        "the Wazuh indexer on airdr-siem stays as the OpenSearch store.",
    },
    {
        "name": "IRDP OpenSearch poll",
        "retired": "2026-11-18",
        "note": "Replaced by the Kafka -> Faust stream on airdr-ml.",
    },
    {
        "name": "VirusTotal lookups",
        "retired": "2026-11-21",
        "note": "Never configured. Threat intel now comes from M4 (abuse.ch MalwareBazaar, "
        "ThreatFox, URLhaus; OTX as context).",
    },
    {
        "name": "aggregator / ml-worker containers (airdr-ml)",
        "retired": "2026-11-18",
        "note": "Idle leftovers of the pre-redesign pipeline; nothing feeds them.",
    },
]


def _parse_iso(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _tcp_status(host: str, port: int, timeout: float) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "reachable"
    except OSError:
        return "unreachable"


class PipelineHealthReader:
    def __init__(
        self,
        *,
        latest_detection: Callable[[], Optional[Dict[str, Any]]],
        list_actions: Callable[[], List[Dict[str, Any]]],
        m4_url: Optional[str] = None,
        kafka_host: Optional[str] = None,
        kafka_port: int = 9092,
        kafka_ssh_port: int = 22,
        timeout: float = 2.0,
        http_get: Optional[Callable[..., Any]] = None,
        tcp_status: Callable[[str, int, float], str] = _tcp_status,
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.latest_detection = latest_detection
        self.list_actions = list_actions
        self.m4_url = m4_url.rstrip("/") if m4_url else None
        self.kafka_host = kafka_host
        self.kafka_port = kafka_port
        self.kafka_ssh_port = kafka_ssh_port
        self.timeout = timeout
        self._http_get = http_get
        self._tcp_status = tcp_status
        self._now = now

    # --- individual checks -------------------------------------------------

    def _detection_pipeline(self) -> Dict[str, Any]:
        row = {
            "id": "detection_pipeline",
            "name": "Detection pipeline (Falco -> Kafka -> Faust -> ML v5)",
            "runs_on": "airdr-target -> airdr-kafka -> airdr-ml",
        }
        try:
            latest = self.latest_detection()
        except Exception:  # never raise from a health read
            latest = None
        ts = _parse_iso((latest or {}).get("@timestamp"))
        if ts is None:
            return {**row, "status": "unknown", "detail": "No ML detection found in the store."}
        age = (self._now() - ts).total_seconds()
        minutes = max(0, int(age // 60))
        detail = f"Newest ML detection {minutes} min ago ({(latest or {}).get('model_version') or 'model ?'})."
        status = "active" if age <= DETECTION_STALE_AFTER_SECONDS else "stale"
        return {**row, "status": status, "detail": detail}

    def _kafka(self, pipeline: Dict[str, Any]) -> Dict[str, Any]:
        """The broker port is NOT probed: airdr-kafka's UFW allows 9092 only
        from airdr-target (producer) and airdr-ml (consumer), on purpose, so
        a probe from airdr-detect is always dropped and read "unreachable"
        for a healthy broker (seen live 2026-12-04). Instead: the VM's SSH
        port says whether the host is up, and fresh ML detections say the
        broker is passing events - they can only arrive through Kafka."""
        row = {"id": "kafka", "name": "Kafka broker", "runs_on": "airdr-kafka"}
        if not self.kafka_host:
            return {**row, "status": "unknown", "detail": "AIRDR_KAFKA_HOST not set on this backend."}
        vm = self._tcp_status(self.kafka_host, self.kafka_ssh_port, self.timeout)
        note = (
            f"Port {self.kafka_port} is not probed: the broker's firewall only admits airdr-target and "
            "airdr-ml, by design."
        )
        if vm == "unreachable":
            return {**row, "status": "unreachable", "detail": f"VM {self.kafka_host} does not answer on SSH. " + note}
        if pipeline.get("status") == "active":
            return {
                **row,
                "status": "active",
                "detail": "Passing events: fresh ML detections can only arrive through Kafka. VM up. " + note,
            }
        return {
            **row,
            "status": "unknown",
            "detail": "VM up, but no fresh detections to show the broker is passing events. " + note,
        }

    def _m4(self) -> Dict[str, Any]:
        row = {"id": "m4_threat_intel", "name": "M4 threat intel (abuse.ch + OTX)", "runs_on": "airdr-ml"}
        if not self.m4_url:
            return {**row, "status": "unknown", "detail": "M4_THREAT_INTEL_URL not set on this backend."}
        get = self._http_get
        if get is None:
            import requests  # lazy import, same convention as the other readers

            get = requests.get
        try:
            resp = get(f"{self.m4_url}/health", timeout=self.timeout)
            body = resp.json() if resp.status_code == 200 else None
        except Exception:
            body = None
        if not isinstance(body, dict):
            return {**row, "status": "unreachable", "detail": f"{self.m4_url}/health did not answer."}
        mode = str(body.get("mode") or "unknown")
        detail = f"Mode {mode}; abuse.ch key {body.get('abusech_key', '?')}; OTX key {body.get('otx_key', '?')}."
        if mode.upper() == "MOCK":
            detail += " Matches come from M4's canned mock IOC list, not from the live abuse.ch API."
        return {**row, "status": "active", "mode": mode, "detail": detail}

    def _watcher(self) -> Dict[str, Any]:
        row = {
            "id": "fast_local_watcher",
            "name": "Fast local watcher (cgroup quarantine + BPF)",
            "runs_on": "airdr-target",
        }
        enabled = os.environ.get("LOCAL_FAST_FREEZE_ENABLED", "0") == "1"
        try:
            cases = [a for a in self.list_actions() if a.get("playbook_id") == "PB-FAST-FREEZE"]
        except Exception:
            cases = []
        last = max((a.get("created_at") or "" for a in cases), default="")
        last_txt = f"Last freeze report {last[:19].replace('T', ' ')} UTC." if last else "No freeze report yet."
        if not enabled:
            return {
                **row,
                "status": "disabled",
                "detail": "ARM ignores watcher reports (LOCAL_FAST_FREEZE_ENABLED is not 1). " + last_txt,
            }
        return {
            **row,
            "status": "enabled",
            "detail": "ARM accepts watcher freeze reports and holds them as cases. " + last_txt
            + " The watcher only reports when it trips, so no recent report is normal.",
        }

    # --- public --------------------------------------------------------------

    def components(self) -> List[Dict[str, Any]]:
        pipeline = self._detection_pipeline()
        return [pipeline, self._kafka(pipeline), self._m4(), self._watcher()]
