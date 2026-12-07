"""
Flask app exposing the ARM API (planning/arm-playbooks-spec.md).

This IS the real app running in production on `airdr-detect`, served by
`airdr-flask.service` (`ansible-devops-staff`'s `setup_airdr_detect.yml`) via
`python -m backend.app` - it replaced that playbook's own original inline
placeholder app early in this project (this docstring previously still
described that as future work; corrected 2026-10-15's backend-wide latency
audit after finding it no longer matched reality). `python -m backend.app`
also still works standalone with harmless demo defaults and no live infra
contacted unless a trigger actually names a reachable host.

**Already runs threaded** - checked, not assumed, during the 2026-10-15
backend-wide latency audit: `Flask.run()` (not raw `werkzeug.serving.
run_simple`, which this module never calls directly) defaults `threaded=
True` itself (`options.setdefault("threaded", True)`, confirmed directly
against the installed Flask 3.1.3 source, and live: 3 concurrent 1s-sleep
requests against a real benchmark route completed in ~1.0s total, not
~3s). The `threaded=True` passed explicitly below is a no-op, kept only to
make the real, already-true behavior explicit rather than implicit - an
EARLIER version of this comment incorrectly claimed threading had never
been turned on and needed enabling; that was wrong, corrected here. What
WAS a real, independently-confirmed gap from that same audit:
`InMemoryCaseStore`/`InMemoryThreatIntelCache` were missing the lock
`InMemoryActionStore` already had despite both docstrings claiming to
"mirror it exactly" - since this app has been multi-threaded all along,
that was a live, already-exploitable gap, not a future-proofing measure;
both are fixed now (see their own docstrings in backend/aicm.py/
backend/risk_fusion.py).

Routes - "auth" column per task B0.5 (planning/dashboard-implementation-
task-breakdown.md's Open Decision #1; backend/auth.py's own module
docstring has the full scope-boundary reasoning for which routes are
gated and why):
  POST /api/auth/login                   [no auth - this IS the login]
  GET  /api/auth/me                      [auth required, any role]
  POST /api/arm/trigger              - synthetic trigger payload (S4 of the
                                        spec): {risk_tier, entity, host,
                                        signals, process_id, ...}
                                        [no auth - service-to-service,
                                        see backend/auth.py's docstring]
  POST /api/arm/fast_freeze          - raw, pre-corroboration signal (task
                                        "fast-path freeze", 2026-12-02):
                                        {host, entity, process_id,
                                        trigger_timestamp} - see
                                        backend/arm.py's own
                                        handle_fast_freeze_signal()
                                        [no auth - service-to-service]
  POST /api/arm/sweep_fast_freezes   - releases expired fast-freeze records
                                        with no corroboration - meant for an
                                        external timer, not a human
                                        [no auth - service-to-service]
  POST /api/actions/<action_id>/approve  [auth required, any role]
  POST /api/actions/<action_id>/deny     [auth required, any role]
  POST /api/actions/<action_id>/undo     [auth required, any role]
  GET  /api/actions[?status=&risk_tier=&signal=&host=&since=&until=
                     &search=&limit=&offset=] - task B0.2 (pagination/
                                        filtering; planning/dashboard-
                                        implementation-task-breakdown.md):
                                        the Figma Alerts screen's own
                                        filter bar (Severity/Detection
                                        type/Response state/Host/Time
                                        range + search), mapped onto
                                        risk_tier/signal/status/host/
                                        since+until/search; limit+offset
                                        pagination with a "total" count
                                        in the response ("Showing 1-20 of
                                        80") - see this route's own
                                        comments for the exact mapping.
                                        [auth required, any role]
  POST /api/ingest/raw-alert         - event-driven ML ingest (task
                                        ml-event-driven-ingest; planning/
                                        ml-event-driven-architecture-spec.md
                                        Option A): one Wazuh active-response
                                        envelope's `parameters.alert`, from a
                                        NEW sibling active-response script
                                        bound to the same honey-file rule IDs
                                        (100100/103) `arm-trigger.py` already
                                        uses - see backend/live_ingest.py's
                                        module docstring for the full design.
                                        [no auth - service-to-service]
  GET  /api/detections[?limit=&before=&host_id=] - task "detection feed endpoint"
                                        (B0.1, planning/dashboard-
                                        implementation-task-breakdown.md):
                                        every ML-scored window, not just the
                                        ones that crossed ARM's trigger
                                        threshold - see backend/
                                        detections.py's module docstring.
                                        [auth required, any role]
  GET  /api/dashboard/summary        - task B0.4: active_alerts_count +
                                        critical_alerts_count only - no
                                        honeyfile/host fields (no real
                                        data source yet; see this route's
                                        own comments).
                                        [auth required, any role]
  GET  /api/system/storage-health    - SDD §9.3: real used_bytes/
                                        target_bytes/percent_used/status
                                        ("ok"|"warning"|"critical"|
                                        "unknown") for this project's own
                                        ai-rdr-* index footprint.
                                        [auth required, any role]
  GET  /api/system/health            - task B1.4: real component status
                                        (opensearch cluster health,
                                        airdr_m2_service, airdr_flask_
                                        service, virustotal_api_key_
                                        configured, pathpredict_wired) -
                                        see backend/system_health.py's
                                        module docstring.
                                        [auth required, any role]
  GET  /api/system/hosts             - real TCP-reachability per known
                                        airdr-*/Proxmox host - see
                                        backend/host_health.py's module
                                        docstring for what's checked and
                                        its one disclosed blind spot.
                                        [auth required, any role]
  GET  /api/threat-intel[?limit=&offset=] - task B1.2: real cached
                                        VirusTotal/local-fallback lookups
                                        (backend/risk_fusion.py's
                                        OpenSearchThreatIntelCache), each
                                        with a disclosed reputation_tier
                                        mapping - see that module's
                                        reputation_tier() docstring.
                                        [auth required, any role]
  GET  /api/honeyfiles             - task B1.3: the 7 known decoy files
                                        on airdr-target, reported as a
                                        deployed-via-Ansible fact, never
                                        a live SSH probe (checking a
                                        honeypot IS the attack
                                        signature - see
                                        backend/honeyfiles.py's module
                                        docstring for the real incident
                                        that proved it).
                                        [auth required, any role]
  GET  /api/alerts/<id>/explanation  - task B1.5: real SHAP attribution
                                        over the real RF+XGBoost ensemble
                                        (backend/shap_explain.py) -
                                        available=false (not a 404) for
                                        a real action with no ML-sourced
                                        trigger.
                                        [auth required, any role]
  GET  /api/events/stream            - task B0.3: SSE live-update nudge
                                        ({"type": "action_created"|
                                        "action_updated", "action_id":
                                        ...} frames) - see backend/
                                        events.py's module docstring and
                                        this route's own wire-contract
                                        comment.
                                        [auth required, any role]
  GET  /health                           [no auth - liveness check, incl.
                                        this project's own deploy script]
"""

from __future__ import annotations

import json
import os
import queue
from pathlib import Path
from typing import Any, Dict, List, Optional

import urllib3

# irdp/event_source.py's own HTTPS client intentionally runs with
# verify_ssl=False (airdr-siem's cert is self-signed, confirmed accepted
# risk for this lab). Found live, 2026-11-16: urllib3 re-raises
# InsecureRequestWarning on every single such request with no built-in
# dedup across threads - confirmed via journalctl as a continuous stream
# of warnings correlated 1:1 with /api/ingest/raw-alert and IRDP's own
# poll loop, on a process already running 241 threads (Flask's own
# threaded=True). Each warning costs real CPU (stack introspection +
# formatting under the GIL) - this process was found pinned at ~77% CPU
# with a 2-core VM's load average sitting at ~14-15 during otherwise
# ordinary operation. Suppressing the warning changes nothing about the
# actual (already-accepted) TLS behavior - it only stops re-raising a
# warning for a risk that's already been decided on.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from flask import Flask, Response, current_app, g, jsonify, request
from functools import wraps

from . import aicm
from .aicm import CaseStore, OpenSearchCaseStore
from .arm import ARM, ActionStore, OpenSearchActionStore, OpenSearchResponseAuditWriter, ResponseAuditWriter, effective_risk_tier, related_containment
from .pipeline_health import RETIRED_COMPONENTS, PipelineHealthReader
from .threat_intel_matches import threat_intel_matches
from .auth import DEFAULT_USERS_PATH, InMemoryUserStore, UserStore, YamlUserStore, decode_token, issue_token, verify_password
from .detections import DetectionStore, InMemoryDetectionStore, OpenSearchDetectionStore
from .events import EventBus
from .honeyfiles import (
    KNOWN_HONEYFILE_PATHS,
    StaticHoneyFileReader,
    WATCHED_HONEYFILE_DIRS,
    load_custom_honeyfiles,
    now_iso as honeyfile_now_iso,
    remove_custom_honeyfile,
    save_custom_honeyfile,
)
from .host_controller import HostController, SSHHostController
from .irdp.writer import EventWriter, OpenSearchEventWriter
from .live_ingest import LiveWindowBuffer, ingest_raw_alert
from .m2_client import M2Client, RealM2Client
from .pathpredict import (
    IncidentTrackerStore,
    InMemoryPathPredictReader,
    OpenSearchIncidentTrackerStore,
    OpenSearchPathPredictReader,
    OpenSearchPathPredictWriter,
    PathPredictReader,
    PathPredictWriter,
)
from . import shap_explain
from .risk_fusion import (
    DEFAULT_THRESHOLD,
    CachedThreatIntelClient,
    InProcessTriggerSender,
    M4ThreatIntelClient,
    NullThreatIntelListingReader,
    OpenSearchThreatIntelCache,
    OpenSearchThreatIntelListingReader,
    RealVirusTotalClient,
    ThreatIntelClient,
    ThreatIntelListingReader,
)
from .storage_health import NullStorageHealthReader, OpenSearchStorageHealthReader, StorageHealthReader
from .host_health import HostHealthReader, LocalHostHealthReader, host_targets_from_env
from .host_isolation import HostIsolationChecker, RealHostIsolationChecker
from .system_health import LocalSystemHealthReader, NullSystemHealthReader, SystemHealthReader


def _default_controller() -> HostController:
    # Demo-scope defaults, overridable via environment variables - see
    # host_controller.py's module docstring for why SSH (not a production
    # in-guest agent) is used here at all. No real credentials are embedded:
    # nothing connects anywhere until a trigger names a reachable host and an
    # action actually runs.
    return SSHHostController(
        ssh_user=os.environ.get("AIRDR_SSH_USER", "ansible-user"),
        ssh_key_path=os.environ.get("AIRDR_SSH_KEY_PATH", "~/.ssh/id_ed25519"),
    )


def _default_action_store() -> Optional[ActionStore]:
    # Only returns a real OpenSearchActionStore when all 3 env vars are
    # present - otherwise None, which lets ARM's own constructor fall back
    # to InMemoryActionStore (e.g. local dev/tests never need to set these).
    # See arm.py's OpenSearchActionStore docstring for why this exists at
    # all: InMemoryActionStore silently loses every pending-approval record
    # on a process restart, found live 2026-09-29.
    host = os.environ.get("AIRDR_OPENSEARCH_HOST")
    username = os.environ.get("AIRDR_OPENSEARCH_USER")
    password = os.environ.get("AIRDR_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchActionStore(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("AIRDR_OPENSEARCH_PORT", "9200")),
    )


def _default_case_store() -> Optional[CaseStore]:
    # Mirrors _default_action_store() exactly, one index/credential over
    # (task 4.6 Phase B, aicm-progress.md): AICM's CaseStore is a dedicated,
    # narrowly-scoped OpenSearch credential (ai-rdr-incident-cases* only),
    # deliberately NOT reused from AIRDR_OPENSEARCH_*/PATHPREDICT_OPENSEARCH_*
    # - same least-privilege reasoning setup_airdr_arm_opensearch.yml's own
    # comment already gives for why ARM's action-state store got its own
    # credential instead of sharing irdp-writer's. None (not a real store)
    # when the 3 required env vars aren't set - local dev/tests never need
    # real OpenSearch credentials, same convention as every other store here.
    host = os.environ.get("AICM_OPENSEARCH_HOST")
    username = os.environ.get("AICM_OPENSEARCH_USER")
    password = os.environ.get("AICM_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchCaseStore(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("AICM_OPENSEARCH_PORT", "9200")),
    )


def _default_response_audit_writer() -> Optional[ResponseAuditWriter]:
    # Mirrors _default_action_store()/_default_case_store() exactly (task 4.1
    # Phase B, closing the "ai-rdr-response-audit-* has a mapping but nothing
    # writes to it" gap AuditLog's own docstring has disclosed since this
    # module was first written). A dedicated credential - same
    # setup_airdr_aicm_opensearch.yml-style playbook, separately scoped -
    # None when the 3 required env vars aren't set, so local dev/tests never
    # need real OpenSearch credentials for this either.
    host = os.environ.get("RESPONSE_AUDIT_OPENSEARCH_HOST")
    username = os.environ.get("RESPONSE_AUDIT_OPENSEARCH_USER")
    password = os.environ.get("RESPONSE_AUDIT_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchResponseAuditWriter(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("RESPONSE_AUDIT_OPENSEARCH_PORT", "9200")),
    )


def _default_event_writer() -> Optional[EventWriter]:
    # Mirrors _default_action_store()/_default_case_store()/
    # _default_response_audit_writer() exactly - deliberately reuses the
    # SAME `IRDP_OPENSEARCH_*` env vars IRDP's own poll service already
    # reads (ansible-devops-staff's setup_airdr_irdp_service.yml), not a
    # new dedicated credential: this is the identical index set
    # (ai-rdr-raw-wazuh-logs-*/-fs-events-*/-normalized-events-*/
    # -ml-detections-*) `OpenSearchEventWriter` already writes for the poll
    # path, so a second, narrower-scoped credential would carry zero
    # least-privilege benefit over just sharing this one. None when the 3
    # required env vars aren't set - local dev/tests never need real
    # OpenSearch credentials, same convention as every other store here.
    host = os.environ.get("IRDP_OPENSEARCH_HOST")
    username = os.environ.get("IRDP_OPENSEARCH_USER")
    password = os.environ.get("IRDP_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchEventWriter(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("IRDP_OPENSEARCH_PORT", "9200")),
    )


def _default_pathpredict_writer() -> Optional[PathPredictWriter]:
    # Task "PathPredict/M2 on the fast path" (2026-10-15) - mirrors every
    # other _default_*() helper exactly. Same `PATHPREDICT_OPENSEARCH_*`
    # env vars the real, already-deployed `run_irdp.py` poll script reads
    # for its own PathPredict wiring (confirmed directly against that
    # script) - reusing the identical credential, not provisioning a new
    # one, since this is the exact same two indices either path writes to.
    host = os.environ.get("PATHPREDICT_OPENSEARCH_HOST")
    username = os.environ.get("PATHPREDICT_OPENSEARCH_USER")
    password = os.environ.get("PATHPREDICT_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchPathPredictWriter(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("PATHPREDICT_OPENSEARCH_PORT", "9200")),
    )


def _default_incident_tracker_store() -> Optional[IncidentTrackerStore]:
    # Same PATHPREDICT_OPENSEARCH_* credential as _default_pathpredict_
    # writer() above - PathPredict's own two real stores (incident-state
    # tracker + prediction writer) always share one credential already
    # (see run_irdp.py), not two separately-provisioned ones.
    host = os.environ.get("PATHPREDICT_OPENSEARCH_HOST")
    username = os.environ.get("PATHPREDICT_OPENSEARCH_USER")
    password = os.environ.get("PATHPREDICT_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchIncidentTrackerStore(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("PATHPREDICT_OPENSEARCH_PORT", "9200")),
    )


def _default_m2_client() -> Optional[M2Client]:
    # Unlike every other _default_*() helper, M2 needs no OpenSearch
    # credential at all - RealM2Client is a plain same-host HTTP client
    # hitting a separately-deployed FastAPI service (airdr-m2.service,
    # confirmed real and already running on airdr-detect at
    # http://127.0.0.1:8000 - see run_irdp.py, which hardcodes that exact
    # URL with no env var). Deliberately NOT hardcoding that default here
    # too: unlike run_irdp.py (a oneshot process - a few wasted seconds on
    # an unreachable M2 costs nothing), this app is the event-driven push
    # path's own long-lived process, and RealM2Client's default 3s timeout
    # would otherwise silently tax EVERY push request by up to 3 extra
    # seconds on any host where M2 isn't actually deployed - exactly the
    # latency this whole feature exists to avoid. None (M2 scoring simply
    # skipped, same as every other optional enrichment) unless M2_BASE_URL
    # is explicitly set.
    base_url = os.environ.get("M2_BASE_URL")
    if not base_url:
        return None
    return RealM2Client(base_url=base_url)


def _default_host_isolation_checker() -> Optional[HostIsolationChecker]:
    # Hosts panel's isolated-vs-down distinction (2026-11-11 - see
    # host_isolation.py's module docstring for the real gap this closes).
    # Needs its own, separately-provisioned Proxmox API token - unlike
    # ProxmoxHostController (host_controller.py), which is demo/test scope
    # and never constructed live, this one IS wired in live when
    # configured. None (isolation check simply skipped, falling back to
    # host_health.py's pre-existing plain "unreachable" status) unless
    # every required env var is set - same all-or-nothing gate every other
    # _default_*() helper above uses.
    api_host = os.environ.get("PROXMOX_API_HOST")
    user = os.environ.get("PROXMOX_API_USER")
    token_name = os.environ.get("PROXMOX_API_TOKEN_NAME")
    token_value = os.environ.get("PROXMOX_API_TOKEN_VALUE")
    if not (api_host and user and token_name and token_value):
        return None
    vmid_map_raw = os.environ.get("PROXMOX_VMID_MAP", "")
    vmid_map: Dict[str, int] = {}
    for pair in vmid_map_raw.split(","):
        pair = pair.strip()
        if not pair:
            continue
        host_id, _, vmid_str = pair.partition("=")
        if host_id and vmid_str.strip().isdigit():
            vmid_map[host_id.strip()] = int(vmid_str.strip())
    return RealHostIsolationChecker(
        api_host=api_host,
        user=user,
        token_name=token_name,
        token_value=token_value,
        vmid_map=vmid_map,
    )


def _default_user_store() -> UserStore:
    # Task B0.5 (dashboard auth) - always a real, non-None store, unlike
    # the optional OpenSearch-backed ones above: auth should always exist
    # regardless of configuration. A missing/absent users.yml means an
    # empty InMemoryUserStore (nobody can log in - the safe, deny-by-
    # default direction), never "skip auth entirely". AIRDR_USERS_FILE
    # lets a deployment point at a different path; unset falls back to
    # backend/users.yml (DEFAULT_USERS_PATH, same sibling-file convention
    # critical_assets.yml already uses).
    path = Path(os.environ.get("AIRDR_USERS_FILE", str(DEFAULT_USERS_PATH)))
    if not path.exists():
        return InMemoryUserStore()
    return YamlUserStore(path)


def _default_jwt_secret_key() -> str:
    # Task B0.5 (dashboard auth). A real, persisted JWT_SECRET_KEY (set via
    # the Ansible-provisioned dashboard_auth.env, same "generate on-host,
    # push to Infisical, wire into the service env" pattern every other
    # credential here uses) is what production MUST set - without it,
    # every process restart generates a fresh random key and silently
    # invalidates every existing session, logging every analyst out. The
    # random fallback below exists ONLY so local dev/tests never need a
    # real secret configured - matches every other credential's "None ->
    # a safe local default" convention, except here "safe" means "random,
    # not a fixed/guessable value" rather than "absent".
    configured = os.environ.get("JWT_SECRET_KEY")
    if configured:
        return configured
    import secrets

    return secrets.token_hex(32)


def _cors_allowed_origins() -> List[str]:
    # Task "dashboard serving + CI/CD" (2026-10-15) - the dashboard
    # (airdr-detect:3000, served separately from this Flask API on
    # airdr-detect:5000) is a genuinely different origin per the
    # browser's same-origin policy (same host, different port still
    # counts) - every fetch() call from `dashboard/src/lib/apiClient.ts`
    # would otherwise be silently blocked by CORS with no visible
    # backend error at all. Env-var configurable (comma-separated),
    # same "sensible real-production default, override via env"
    # convention every other credential/config value in this file
    # already uses - defaults to the dashboard's actual, real serving
    # address (confirmed live: ufw already has 3000/tcp open,
    # explicitly commented "airdr-detect react dashboard", from the
    # original VM provisioning).
    raw = os.environ.get("CORS_ALLOWED_ORIGINS", "http://10.20.0.63:3000")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def require_auth(roles: Optional[set] = None):
    """Route decorator - task B0.5. Checks `Authorization: Bearer <token>`,
    decodes it against this app's own `JWT_SECRET_KEY` (via
    `current_app.config`, not a closed-over variable, so this one
    module-level decorator works for every Flask app instance
    `create_app()` ever builds - tests build several in one process).
    401 for a missing/malformed header or an invalid/expired token - 403
    only when the token is genuinely valid but the role doesn't match
    (a real, if currently unused, distinction: no route today is
    administrator-only, but this is ready for the System Control Panel
    routes task-breakdown.md S5.7 will eventually add)."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return jsonify({"error": "missing or malformed Authorization header"}), 401
            token = header[len("Bearer "):]
            claims = decode_token(token, current_app.config["JWT_SECRET_KEY"])
            if claims is None:
                return jsonify({"error": "invalid or expired token"}), 401
            if roles is not None and claims.get("role") not in roles:
                return jsonify({"error": "insufficient role"}), 403
            g.current_user = {"username": claims.get("sub"), "role": claims.get("role")}
            return view(*args, **kwargs)

        return wrapped

    return decorator


def _default_detection_store() -> Optional[DetectionStore]:
    # Task "detection feed endpoint" (B0.1) - deliberately a NEW, separately
    # provisioned, READ-ONLY credential (ML_DETECTIONS_READ_OPENSEARCH_*),
    # never IRDP_OPENSEARCH_*: that credential (irdp-writer) is scoped to
    # write-only on ai-rdr-* (confirmed live - it cannot read
    # ai-rdr-ml-detections-* today, "no permissions for
    # [indices:data/read/search]") and widening it would give the writer
    # path read access it has never needed, the same least-privilege
    # reasoning every other _default_*() credential split in this file
    # already follows. None when the 3 required env vars aren't set - see
    # create_app()'s own InMemoryDetectionStore() fallback for what that
    # means in practice (an always-empty feed, not a crash).
    host = os.environ.get("ML_DETECTIONS_READ_OPENSEARCH_HOST")
    username = os.environ.get("ML_DETECTIONS_READ_OPENSEARCH_USER")
    password = os.environ.get("ML_DETECTIONS_READ_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchDetectionStore(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("ML_DETECTIONS_READ_OPENSEARCH_PORT", "9200")),
    )


def _default_pathpredict_reader() -> Optional[PathPredictReader]:
    # Live Event Stream's "PRED" lane (§5.6) - a NEW, separately
    # provisioned, READ-ONLY credential (PATHPREDICT_READ_OPENSEARCH_*),
    # never PATHPREDICT_OPENSEARCH_* (the write-capable credential
    # _default_pathpredict_writer()/_default_incident_tracker_store()
    # already use) - same least-privilege reasoning
    # _default_detection_store() just above already follows for its own
    # read path. None when the 3 required env vars aren't set - see
    # create_app()'s own InMemoryPathPredictReader() fallback for what
    # that means in practice (an always-empty feed, not a crash).
    host = os.environ.get("PATHPREDICT_READ_OPENSEARCH_HOST")
    username = os.environ.get("PATHPREDICT_READ_OPENSEARCH_USER")
    password = os.environ.get("PATHPREDICT_READ_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchPathPredictReader(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("PATHPREDICT_READ_OPENSEARCH_PORT", "9200")),
    )


def _default_storage_health_reader() -> Optional[StorageHealthReader]:
    # SDD §9.3 storage-monitoring panel - real gap found during the
    # capacity/load test (2026-10-22, planning/capacity-load-test-
    # spec.md). A NEW, separately-provisioned, stats-only credential
    # (STORAGE_HEALTH_OPENSEARCH_*) - deliberately not reused from any
    # other OpenSearch credential in this file, same least-privilege
    # reasoning every other _default_*() credential split here already
    # follows (storage_health_role grants indices_monitor/cluster_monitor
    # only, no document read/write access at all - see
    # ansible-devops-staff's setup_airdr_storage_health_credential.yml).
    # None when the 3 required env vars aren't set - create_app()'s own
    # NullStorageHealthReader() fallback means that's a clean
    # status="unknown" response, not a crash.
    host = os.environ.get("STORAGE_HEALTH_OPENSEARCH_HOST")
    username = os.environ.get("STORAGE_HEALTH_OPENSEARCH_USER")
    password = os.environ.get("STORAGE_HEALTH_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchStorageHealthReader(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("STORAGE_HEALTH_OPENSEARCH_PORT", "9200")),
    )


def _default_system_health_reader() -> Optional[SystemHealthReader]:
    # Task B1.4 (Integrations screen) - deliberately reuses
    # STORAGE_HEALTH_OPENSEARCH_* (never provisions a new credential - its
    # indices_monitor/cluster_monitor scope already covers _cluster/health,
    # confirmed before writing this) rather than a dedicated one, unlike
    # every OTHER _default_*() credential split in this file: there's no
    # least-privilege reason to separate "read index stats" from "read
    # cluster status" when they're the same read-only scope against the
    # same cluster. None only when storage-health itself isn't configured
    # either - create_app()'s own NullSystemHealthReader() fallback means
    # that's every component reported "unknown", not a crash.
    host = os.environ.get("STORAGE_HEALTH_OPENSEARCH_HOST")
    username = os.environ.get("STORAGE_HEALTH_OPENSEARCH_USER")
    password = os.environ.get("STORAGE_HEALTH_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return LocalSystemHealthReader(
        opensearch_host=host,
        opensearch_username=username,
        opensearch_password=password,
        opensearch_port=int(os.environ.get("STORAGE_HEALTH_OPENSEARCH_PORT", "9200")),
    )


def _default_threat_intel_listing_reader() -> Optional[ThreatIntelListingReader]:
    # Task B1.2 (Threat Intelligence screen) - deliberately a NEW,
    # separately-provisioned, READ-ONLY credential
    # (THREAT_INTEL_READ_OPENSEARCH_*), never threat_intel_cache_role's own
    # write-capable one run_irdp.py's live poll path uses - same
    # least-privilege read/write split as ML_DETECTIONS_READ_OPENSEARCH_*
    # vs IRDP_OPENSEARCH_* above. None when the 3 required env vars
    # aren't set - create_app()'s own NullThreatIntelListingReader()
    # fallback means an empty, honest listing, never a crash.
    host = os.environ.get("THREAT_INTEL_READ_OPENSEARCH_HOST")
    username = os.environ.get("THREAT_INTEL_READ_OPENSEARCH_USER")
    password = os.environ.get("THREAT_INTEL_READ_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        return None
    return OpenSearchThreatIntelListingReader(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("THREAT_INTEL_READ_OPENSEARCH_PORT", "9200")),
    )


def _default_threat_intel_client() -> Optional[ThreatIntelClient]:
    # Task "wire-threat-intel-into-honeyfile-fusion" (2026-12-02) - ARM's
    # own honeyfile path needs the same real threat-intel backend M2's
    # fuse() path already gets (ml_pipeline/faust_app/app.py, wired via
    # ml_pipeline/worker/worker.py's build_threat_intel_client()). That
    # function can't be imported directly here: ml_pipeline/worker/
    # worker.py itself imports FROM backend.app, so importing it back
    # would be a circular import. Same selection logic, duplicated
    # deliberately rather than restructured, reading the same plain env
    # vars that function's own docstring already documents (M4 preferred
    # when configured; VirusTotal, cached the same way run_irdp.py's own
    # poll path already does, as the fallback; None - a real, supported
    # mode, same as every other _default_*() helper in this file - when
    # neither is configured).
    m4_url = os.environ.get("M4_THREAT_INTEL_URL")
    if m4_url:
        return M4ThreatIntelClient(base_url=m4_url)

    vt_key = os.environ.get("VIRUSTOTAL_API_KEY")
    ti_host = os.environ.get("THREAT_INTEL_OPENSEARCH_HOST")
    ti_user = os.environ.get("THREAT_INTEL_OPENSEARCH_USER")
    ti_password = os.environ.get("THREAT_INTEL_OPENSEARCH_PASSWORD")
    if not (vt_key and ti_host and ti_user and ti_password):
        return None
    cache = OpenSearchThreatIntelCache(
        host=ti_host,
        username=ti_user,
        password=ti_password,
        port=int(os.environ.get("THREAT_INTEL_OPENSEARCH_PORT", "9200")),
    )
    return CachedThreatIntelClient(RealVirusTotalClient(api_key=vt_key), cache)


def create_app(
    controller: Optional[HostController] = None,
    arm_instance: Optional[ARM] = None,
    case_store: Optional[CaseStore] = None,
    event_writer: Optional[EventWriter] = None,
    live_window_buffer: Optional[LiveWindowBuffer] = None,
    pathpredict_writer: Optional[PathPredictWriter] = None,
    incident_tracker_store: Optional[IncidentTrackerStore] = None,
    m2_client: Optional[M2Client] = None,
    detection_store: Optional[DetectionStore] = None,
    pathpredict_reader: Optional[PathPredictReader] = None,
    user_store: Optional[UserStore] = None,
    jwt_secret_key: Optional[str] = None,
    event_bus: Optional[EventBus] = None,
    storage_health_reader: Optional[StorageHealthReader] = None,
    system_health_reader: Optional[SystemHealthReader] = None,
    host_health_reader: Optional[HostHealthReader] = None,
    threat_intel_listing_reader: Optional[ThreatIntelListingReader] = None,
    pipeline_health_reader: Optional[PipelineHealthReader] = None,
    threat_intel_client: Optional[ThreatIntelClient] = None,
    honeyfile_registry_path: Optional[Path] = None,
    **arm_kwargs: Any,
) -> Flask:
    """Build the Flask app. Tests should pass a fake `controller` (see
    backend/tests/fakes.py) and/or an explicit `arm_instance`, `honeyfile_
    registry_path` pointing at a tmp_path (same reasoning as audit_log_path/
    allow_list_path below - POST /api/honeyfiles must never write into the
    real backend/ package directory during a test run), and should
    always pass `audit_log_path=`/`allow_list_path=` pointing at a tmp_path so
    test runs don't write into the real backend/ package directory."""
    app = Flask(__name__)

    # Task "dashboard serving + CI/CD" (2026-10-15) - see
    # _cors_allowed_origins()'s own docstring for why this exists at
    # all. Applies uniformly to every response (service-to-service
    # routes included - harmless: a server-to-server caller never sends
    # a browser-set Origin header, so these headers are simply never
    # added for those calls). Flask already auto-answers OPTIONS
    # preflight requests at the routing layer, before @require_auth()
    # or any view function ever runs (confirmed directly against the
    # installed Flask source, not assumed) - this hook only needs to
    # add the CORS-specific headers on top of whatever response Flask
    # already produced, never special-case preflight separately.
    cors_allowed_origins = _cors_allowed_origins()

    @app.after_request
    def _add_cors_headers(response):
        origin = request.headers.get("Origin")
        if origin and origin in cors_allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            # PUT/DELETE added 2026-10-29 for /api/honeyfiles' update/
            # delete routes - missing them here was a real live bug: a
            # cross-origin PUT/DELETE needs its preflight OPTIONS response
            # to list the real method before the browser will even send
            # the actual request, so it failed as a raw network-level CORS
            # rejection (never reaching this backend at all, no JSON body,
            # no ApiRequestError on the frontend - just "Could not update/
            # delete the decoy file."). See test_cors_allowed_methods_
            # covers_every_real_route_method below for the regression test
            # that should catch this class of bug for any future method.
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        return response

    # Task B0.5 (dashboard auth) - always real/non-None (see each
    # _default_*() helper's own docstring for why).
    app.config["JWT_SECRET_KEY"] = jwt_secret_key or _default_jwt_secret_key()
    live_user_store = user_store or _default_user_store()

    action_store = arm_kwargs.pop("action_store", None) or _default_action_store()
    response_audit_writer = arm_kwargs.pop("response_audit_writer", None) or _default_response_audit_writer()
    # Task B0.3 (SSE event stream) - always a real, non-None EventBus
    # (see its own module docstring for why: a single in-process
    # instance, no external credential to gate on, so unlike the
    # OpenSearch-backed stores above there's no "None means not
    # configured" case to handle). Constructed here, once, same scope
    # as every other shared resource `create_app()` wires at app-
    # creation time - this exact instance is what the new
    # GET /api/events/stream route (below) subscribes clients to.
    live_event_bus = event_bus or EventBus()
    # Moved up from its own original spot below (the "Event-driven ML
    # ingest" block's own comment still describes why this writer exists
    # and is built once per process) so it can be passed into ARM's own
    # constructor here - real gap found live 2026-11-19: ARM.handle_trigger()
    # needed this exact writer to keep GET /api/detections populated for
    # every trigger source, not just IRDP's own poll path (now stopped).
    # See ARM.__init__'s own event_writer docstring for the full story.
    live_event_writer = event_writer or _default_event_writer()
    arm = arm_instance or ARM(
        controller=controller or _default_controller(),
        action_store=action_store,
        response_audit_writer=response_audit_writer,
        event_bus=live_event_bus,
        event_writer=live_event_writer,
        threat_intel_client=threat_intel_client or _default_threat_intel_client(),
        **arm_kwargs,
    )
    app.config["ARM"] = arm

    # AICM (task 4.6) keeps a process-wide default CaseStore rather than one
    # ARM/actions.py thread explicitly (see backend/aicm.py's module docstring
    # for why) - wiring it here, once, at app-creation time, same scope as
    # ARM's own action_store wiring just above. An explicit case_store=
    # argument wins over the environment, same precedence action_store=
    # already has. Only ever calls set_default_store() when there's a real
    # store to install (explicit arg or real env-backed credential) - leaves
    # whatever's already the default (e.g. a test's InMemoryCaseStore from
    # conftest.py's autouse fixture) untouched otherwise, rather than
    # unconditionally overwriting a process-wide global on every call.
    real_case_store = case_store or _default_case_store()
    if real_case_store is not None:
        aicm.set_default_store(real_case_store)

    # Event-driven ML ingest (task ml-event-driven-ingest) - one long-lived
    # EventWriter and LiveWindowBuffer per process, matching every other
    # store/writer wired above (constructed once at app-creation time, not
    # per-request): the whole point of putting this receiver on an
    # already-long-lived Flask process rather than a oneshot invocation is
    # that the archival writer and the per-entity window buffers stay warm
    # across requests (see backend/live_ingest.py's module docstring).
    # `InProcessTriggerSender` wraps this SAME `arm` instance (not a fresh
    # one) - a fused result built from this path triggers the identical
    # ARM instance the ordinary /api/arm/trigger route and IRDP's own poll
    # path (when wired with an HttpTriggerSender pointed at this host) use.
    # (live_event_writer itself now built earlier, above, so it can be
    # passed into ARM's own constructor too - see that assignment's
    # comment.)
    live_window_buffer = live_window_buffer or LiveWindowBuffer()
    live_trigger_sender = InProcessTriggerSender(arm)

    # PathPredict + M2 on the fast path (task "PathPredict/M2 on the fast
    # path", 2026-10-15) - closes the real asymmetry this session's own
    # status review surfaced: until now, this push path ran ML scoring +
    # Risk Fusion + the ARM trigger, but PathPredict's forecast and M2's
    # secondary opinion only ever ran via IRDP's (now safety-net) poll, up
    # to ~10s behind. `host_controller=arm.controller` deliberately reuses
    # the SAME SSHHostController instance ARM itself uses (not a second,
    # separately-constructed one) - same connection-reuse reasoning as
    # every other shared resource wired in this function, and it's the
    # exact identity (`arm-executor`) `run_irdp.py`'s own separate
    # SSHHostController already uses for this, just without needing a
    # second SSH connection cache for it. All three of
    # pathpredict_writer/incident_tracker_store/host_controller must be
    # non-None together for PathPredict to activate at all (see
    # process_batch()'s own docstring) - host_controller always is, so in
    # practice this is gated purely on whether PATHPREDICT_OPENSEARCH_* is
    # configured.
    live_pathpredict_writer = pathpredict_writer or _default_pathpredict_writer()
    live_incident_tracker_store = incident_tracker_store or _default_incident_tracker_store()
    live_m2_client = m2_client or _default_m2_client()

    # Detection feed (task "detection feed endpoint", B0.1) - always a real,
    # non-None store (falls back to an always-empty InMemoryDetectionStore,
    # matching ARM's own action_store default - never a 503, this is a read
    # path with a harmless empty-feed degraded mode, not a write path with
    # nothing useful to do without real infra).
    live_detection_store = detection_store or _default_detection_store() or InMemoryDetectionStore()

    # PathPredict read feed (Live Event Stream's "PRED" lane, §5.6) -
    # always a real, non-None reader (falls back to an always-empty
    # InMemoryPathPredictReader, matching live_detection_store's own
    # "harmless empty-feed degraded mode" convention just above).
    live_pathpredict_reader = pathpredict_reader or _default_pathpredict_reader() or InMemoryPathPredictReader()

    # Storage-health panel (SDD §9.3) - always a real, non-None reader
    # (falls back to NullStorageHealthReader, a clean status="unknown"
    # degraded mode - never a 503, same "harmless empty/unknown read
    # path" convention as live_detection_store just above).
    live_storage_health_reader = storage_health_reader or _default_storage_health_reader() or NullStorageHealthReader()

    # Integrations panel (task B1.4) - always a real, non-None reader
    # (falls back to NullSystemHealthReader, every component "unknown" -
    # same harmless degraded-mode convention as every other reader above).
    live_system_health_reader = system_health_reader or _default_system_health_reader() or NullSystemHealthReader()

    # Live pipeline components (2026-12-04) - see pipeline_health.py. The
    # Kafka default matches host_health.py's own hard-coded inventory.
    live_pipeline_health_reader = pipeline_health_reader or PipelineHealthReader(
        latest_detection=lambda: next(iter(live_detection_store.list(limit=1)), None),
        list_actions=lambda: arm.list_actions(),
        m4_url=os.environ.get("M4_THREAT_INTEL_URL"),
        kafka_host=os.environ.get("AIRDR_KAFKA_HOST", "10.20.0.67"),
        kafka_port=int(os.environ.get("AIRDR_KAFKA_PORT", "9092")),
        # Port used to check that the Kafka host is up: SSH in the lab (the
        # broker port is firewalled from this host); the broker port itself
        # in the Docker Compose lab, where the broker container has no SSH.
        kafka_ssh_port=int(os.environ.get("AIRDR_KAFKA_PROBE_PORT", "22")),
    )

    # Hosts panel (new - real liveness gap found 2026-11-07: nothing
    # anywhere checked whether a peer airdr-* host or Proxmox node was
    # actually reachable). Unlike every other *_reader above, this one
    # needs no credential at all (see host_health.py's module docstring),
    # so there's no _default_host_health_reader() gate - LocalHostHealthReader
    # is always constructible. The isolation-vs-down distinction
    # (host_isolation.py, 2026-11-11) DOES need its own credential -
    # _default_host_isolation_checker() returns None (degrading to
    # host_health.py's pre-existing plain "unreachable" status) unless
    # that's separately configured.
    live_host_health_reader = host_health_reader or LocalHostHealthReader(
        targets=host_targets_from_env(),
        isolation_checker=_default_host_isolation_checker(),
        # ARM-isolation detection (2026-11-16) - deliberately the already-
        # constructed `arm` instance's own `list_actions()`, not a new
        # OpenSearch credential: this needs zero awareness of where/how
        # ARM's own action store is actually backed (OpenSearch vs
        # in-memory), unlike `isolation_checker` above, which talks to the
        # Proxmox API directly - a different, explicitly out-of-scope
        # trust boundary for this application layer.
        action_lister=arm.list_actions,
    )

    # Threat Intelligence panel (task B1.2) - always a real, non-None
    # reader (falls back to NullThreatIntelListingReader, an honest empty
    # listing - same harmless degraded-mode convention as every other
    # reader above).
    live_threat_intel_listing_reader = (
        threat_intel_listing_reader or _default_threat_intel_listing_reader() or NullThreatIntelListingReader()
    )

    # Honey Files panel (task B1.3) - deliberately NOT an SSH probe (see
    # backend/honeyfiles.py's own module docstring for the real incident
    # this caused live, 2026-10-28, when it was one: checking a
    # honeypot's contents is indistinguishable from an attacker doing
    # the same thing, so it was setting off its own alarm on every
    # dashboard page load).
    live_honeyfile_reader = StaticHoneyFileReader(custom_registry_path=honeyfile_registry_path)

    @app.post("/api/auth/login")
    def login() -> Any:
        body: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        username = body.get("username")
        password = body.get("password")
        user = live_user_store.get(username) if username else None
        # Generic failure message either way - never discloses whether
        # the username existed at all (standard practice, avoids username
        # enumeration via response differences).
        if user is None or not verify_password(password or "", user.password_hash):
            return jsonify({"error": "invalid credentials"}), 401
        token = issue_token(user, app.config["JWT_SECRET_KEY"])
        return jsonify({"token": token, "username": user.username, "role": user.role})

    @app.get("/api/auth/me")
    @require_auth()
    def me() -> Any:
        return jsonify(g.current_user)

    # Task B0.5 (dashboard auth) - POST /api/arm/trigger and POST
    # /api/ingest/raw-alert are deliberately NOT gated behind @require_auth:
    # both are service-to-service calls from Wazuh active-response scripts
    # on airdr-siem (arm-trigger.py / the ML-ingest sibling script), not
    # human dashboard sessions - see backend/auth.py's own module docstring
    # for the full scope-boundary reasoning. Likewise GET /health below
    # (this project's own deploy script's health check hits it).
    @app.post("/api/arm/trigger")
    def trigger() -> Any:
        payload: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        result = arm.handle_trigger(payload)
        status_code = 400 if result.get("status") == "rejected" else 200
        return jsonify(result), status_code

    # Task "fast-path freeze" (2026-12-02) - see backend/arm.py's own
    # _FAST_FREEZE_PLAYBOOK_ID module comment for the full design. Same
    # service-to-service, unauthenticated scope as POST /api/arm/trigger
    # just above: this one's real caller is ml_pipeline/faust_app/app.py's
    # `ingest()` agent, not a dashboard session.
    @app.post("/api/arm/fast_freeze")
    def fast_freeze() -> Any:
        payload: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        result = arm.handle_fast_freeze_signal(payload)
        status_code = 400 if result.get("status") == "rejected" else 200
        return jsonify(result), status_code

    # Intended caller is an external timer (this project's own established
    # "systemd-timer-triggered oneshot hits a stateless endpoint" shape,
    # e.g. ansible-devops-staff's airdr-zeek-shipper.service), not a human -
    # same unauthenticated, service-to-service scope as the two routes just
    # above. Safe to call on any cadence, by more than one caller at once -
    # see ARM.sweep_expired_fast_freezes()'s own docstring.
    @app.post("/api/arm/sweep_fast_freezes")
    def sweep_fast_freezes() -> Any:
        return jsonify(arm.sweep_expired_fast_freezes()), 200

    @app.post("/api/actions/<action_id>/approve")
    @require_auth()
    def approve(action_id: str) -> Any:
        result = arm.approve(action_id, actor=g.current_user["username"])
        return jsonify(result), 404 if result.get("status") == "not_found" else 200

    @app.post("/api/actions/<action_id>/deny")
    @require_auth()
    def deny(action_id: str) -> Any:
        # denial_reason (task "human-feedback training loop", 2026-10-15) -
        # optional, free-form body field: {"denial_reason": "false_positive"}.
        # A dashboard (task 5, not built here) would eventually offer this
        # as a small choice (false_positive/wrong_playbook/other) next to
        # the Deny button - see backend/arm.py's DENIAL_REASON_* constants.
        body: Dict[str, Any] = request.get_json(silent=True) or {}
        result = arm.deny(action_id, denial_reason=body.get("denial_reason"), actor=g.current_user["username"])
        return jsonify(result), 404 if result.get("status") == "not_found" else 200

    @app.post("/api/actions/<action_id>/undo")
    @require_auth()
    def undo(action_id: str) -> Any:
        result = arm.undo(action_id, actor=g.current_user["username"])
        return jsonify(result), 404 if result.get("status") == "not_found" else 200

    @app.get("/api/actions")
    @require_auth()
    def list_actions() -> Any:
        # Task B0.2 (pagination/filtering; planning/dashboard-
        # implementation-task-breakdown.md). Real design contract, not
        # invented: the Figma Alerts screen's own filter bar (dashboard-
        # vs-backend-gap.md's "Alerts" section) has 5 dropdowns -
        # Severity, Detection type, Response state, Host, Time range -
        # plus a search box and page-based pagination ("Showing 1-20 of
        # 80"). Mapped onto the real ActionStore record shape
        # (backend/arm.py's handle_trigger()):
        #   status        = Response state (already existed before B0.2)
        #   risk_tier     = Severity   (trigger.risk_tier)
        #   signal        = Detection type (trigger.signals contains
        #                   "honeyfile" or "ml_anomaly")
        #   host          = Host      (top-level host field)
        #   since/until   = Time range (ISO-8601, compared as plain
        #                   strings against created_at - safe because
        #                   actions.now_iso() always produces the same
        #                   UTC "+00:00"-offset format, same convention
        #                   /api/detections' "before" cursor already
        #                   uses against @timestamp)
        #   search        = the search box - substring match (case-
        #                   insensitive) against action_id/entity/host;
        #                   a judgment call, not specified further by the
        #                   design itself
        #
        # Filtering/pagination happens here, in Python, after
        # arm.list_actions() - NOT pushed down into ActionStore (unlike
        # /api/detections' OpenSearch-level filtering): this mirrors the
        # existing status filter's own precedent (already implemented
        # this way before B0.2) and is the right scale call for this
        # store - OpenSearchActionStore.all() already fetches up to
        # 10,000 documents in one call; filtering that in Python costs
        # nothing extra at this project's real action volume, and adding
        # query-DSL filter support to ActionStore for every one of these
        # fields would be real added complexity for no practical benefit
        # here.
        records = arm.list_actions()
        all_records = records

        status_filter = request.args.get("status")
        if status_filter:
            records = [r for r in records if r["status"] == status_filter]

        risk_tier_filter = request.args.get("risk_tier")
        if risk_tier_filter:
            # effective_risk_tier(), not the literal trigger.risk_tier -
            # see its own docstring (arm.py): a honey-file trigger never
            # carries a literal risk_tier at all, even though Table
            # 6.4.1a classifies it Critical, so a literal match would
            # silently exclude every honeyfile alert from this filter.
            records = [r for r in records if effective_risk_tier(r.get("trigger", {})) == risk_tier_filter]

        signal_filter = request.args.get("signal")
        if signal_filter:
            records = [r for r in records if signal_filter in (r.get("trigger", {}).get("signals") or [])]

        host_filter = request.args.get("host")
        if host_filter:
            records = [r for r in records if r.get("host") == host_filter]

        since = request.args.get("since")
        if since:
            records = [r for r in records if r.get("created_at", "") >= since]

        until = request.args.get("until")
        if until:
            records = [r for r in records if r.get("created_at", "") <= until]

        search = request.args.get("search")
        if search:
            needle = search.lower()
            records = [
                r
                for r in records
                if needle in (r.get("action_id") or "").lower()
                or needle in (r.get("entity") or "").lower()
                or needle in (r.get("host") or "").lower()
            ]

        # Most recent first - the design's own table implies newest-on-top,
        # same convention /api/detections already uses.
        records = sorted(records, key=lambda r: r.get("created_at", ""), reverse=True)

        total = len(records)

        # limit/offset, not a cursor: the design's own "Showing 1-20 of 80"
        # is a page-numbered UI, not an infinite-scroll feed - a cursor
        # has no natural "of 80" to report, an offset does. Clamped the
        # same way /api/detections' limit already is.
        try:
            limit = int(request.args.get("limit", 20))
        except (TypeError, ValueError):
            limit = 20
        limit = max(1, min(limit, 500))

        try:
            offset = int(request.args.get("offset", 0))
        except (TypeError, ValueError):
            offset = 0
        offset = max(0, offset)

        page = records[offset : offset + limit]

        # Normalize each record's own `trigger.risk_tier` to
        # effective_risk_tier() for the response ONLY - a shallow copy of
        # `trigger` (never the stored record itself: InMemoryActionStore.
        # all()/get() return live references, and approve()/deny()/
        # undo() later look records up by the same identity, so mutating
        # in place here would corrupt what they see). This is what lets
        # the frontend's existing SeverityBadge (reads action.trigger.
        # risk_tier directly, no frontend change needed) show "Critical"
        # for a honey-file trigger instead of a blank dash.
        # related_containment: the fast-freeze / fast-contain records that
        # acted on this alert's process (see arm.related_containment()), so
        # an ML or threat-intel alert no longer reads "nothing has run" while
        # its PID is already frozen or terminated by a separate case.
        page = [
            {
                **r,
                "trigger": {**r.get("trigger", {}), "risk_tier": effective_risk_tier(r.get("trigger", {}))},
                "related_containment": related_containment(r, all_records),
            }
            for r in page
        ]

        return jsonify({"actions": page, "total": total})

    @app.get("/api/detections")
    @require_auth()
    def list_detections() -> Any:
        # limit: clamp to a sane range rather than trusting an arbitrary
        # client-supplied value straight into an OpenSearch `size` - a
        # request for size=10_000_000 would otherwise reach the indexer
        # unchanged. before: an opaque cursor (the previous page's last
        # item's own "@timestamp") - invalid/missing values are simply
        # ignored (treated as "no cursor"), never a 400, matching this
        # project's "degrade gracefully on a read path" convention.
        try:
            limit = int(request.args.get("limit", 50))
        except (TypeError, ValueError):
            limit = 50
        limit = max(1, min(limit, 500))
        # Note for API consumers: @timestamp cursors always contain a "+"
        # (the UTC offset, e.g. "...+00:00") - a query string's "+" means
        # "space", so this value must be percent-encoded ("%2B") by
        # whatever builds the URL, or it silently arrives here as a space
        # instead (found live writing this route's own test).
        before = request.args.get("before") or None
        # host_id (task B0.2) - exact-match filter, same Host-column need
        # the Alerts screen's own Host dropdown has for /api/actions.
        host_id = request.args.get("host_id") or None
        detections = live_detection_store.list(limit=limit, before=before, host_id=host_id)
        return jsonify({"detections": detections})

    @app.get("/api/pathpredict")
    @require_auth()
    def list_pathpredict() -> Any:
        # Live Event Stream's "PRED" lane (§5.6) - PathPredict's first
        # read-exposed route. No `before` cursor (unlike /api/detections
        # just above): PathPredictReader.list()'s own docstring explains
        # why - one current-state document per incident, not a log.
        try:
            limit = int(request.args.get("limit", 50))
        except (TypeError, ValueError):
            limit = 50
        limit = max(1, min(limit, 500))
        host_id = request.args.get("host_id") or None
        predictions = live_pathpredict_reader.list(limit=limit, host_id=host_id)
        return jsonify({"predictions": predictions})

    @app.get("/api/dashboard/summary")
    @require_auth()
    def dashboard_summary() -> Any:
        # Task B0.4 (planning/dashboard-implementation-task-breakdown.md).
        # Deliberately narrow: only fields with a REAL, existing data
        # source, computed the same way /api/actions' own filters already
        # are (arm.list_actions(), filtered in Python - matches that
        # route's precedent and this store's real scale).
        records = arm.list_actions()

        active_alerts_count = sum(1 for r in records if r.get("status") == "pending_approval")
        # critical_alerts_count counts only STILL-PENDING critical-tier
        # actions (changed 2026-10-29, explicit user request: "this metric
        # should be more accurate and do not count resolved"). Previously
        # counted every action EVER logged at critical tier regardless of
        # status - deliberately reversed because a critical incident
        # that's already been approved/denied/undone has already been
        # handled, and showing it as if it still needed attention made
        # this KPI tile read as a running total rather than "how many
        # critical alerts need my attention right now" (which is exactly
        # what active_alerts_count already means for every OTHER tier -
        # this just makes the Critical tile use the same real-time
        # semantics, instead of being the one exception).
        # effective_risk_tier(), not the literal trigger.risk_tier - a
        # honey-file trigger never carries one at all (see its own
        # docstring in arm.py), even though it's real Critical-tier per
        # Table 6.4.1a; a literal-field check here would silently
        # under-count every honeyfile incident out of this KPI.
        critical_alerts_count = sum(
            1
            for r in records
            if r.get("status") == "pending_approval" and effective_risk_tier(r.get("trigger", {})) == "critical"
        )

        # Deliberately NOT included, even though the real Figma Dashboard
        # screen's own KPI strip has tiles for both: a honeyfile-status
        # count (no backend support at all yet - B1.3 is the task that
        # would add a real registry to count against) and a hosts-
        # monitored count (no real fleet/host model exists - B1.4-
        # adjacent). Fabricating plausible-looking numbers for either
        # would violate this project's "never fabricate data" discipline
        # - these keys are genuinely absent from this response, not
        # present as null/0, so a client can tell "not implemented yet"
        # apart from "really zero."
        return jsonify(
            {
                "active_alerts_count": active_alerts_count,
                "critical_alerts_count": critical_alerts_count,
            }
        )

    @app.get("/api/system/storage-health")
    @require_auth()
    def storage_health() -> Any:
        # SDD §9.3's own "Dashboard health panel shows OpenSearch storage
        # status" requirement - real gap found during the capacity/load
        # test, 2026-10-22 (planning/capacity-load-test-spec.md): no
        # backend support for this existed at all. Real, live-queried
        # ai-rdr-* index storage, never a fabricated percentage - see
        # storage_health.py's own NullStorageHealthReader for the
        # unconfigured-degraded-mode case (status="unknown", not 0%).
        return jsonify(live_storage_health_reader.get_storage_health())

    @app.get("/api/system/health")
    @require_auth()
    def system_health() -> Any:
        # Task B1.4 - the Integrations screen's real backend support. Real,
        # live-checked component status (OpenSearch cluster health, the
        # local airdr-m2.service/this process itself, VirusTotal/PathPredict
        # configuration presence) - never a fabricated "all green" status;
        # see system_health.py's own module docstring for what each
        # component actually checks and why no new credential was needed.
        health = live_system_health_reader.get_system_health()
        # components / retired (2026-12-04): the live Falco -> Kafka ->
        # Faust -> ARM path and what it replaced. The older flat keys stay
        # for compatibility.
        health["components"] = live_pipeline_health_reader.components()
        health["retired"] = RETIRED_COMPONENTS
        return jsonify(health)

    @app.get("/api/system/hosts")
    @require_auth()
    def system_hosts() -> Any:
        # New Hosts screen's real backend support - a TCP-connect
        # reachability probe per known airdr-*/Proxmox host, never a
        # fabricated "all up" status. See host_health.py's module
        # docstring for exactly what's checked, on which port/channel,
        # and the one disclosed failure mode this can't cover
        # (airdr-detect/pve-node-1 itself going down).
        return jsonify({"hosts": live_host_health_reader.get_host_health()})

    @app.get("/api/threat-intel")
    @require_auth()
    def threat_intel() -> Any:
        # Task B1.2 - real, live-cached VirusTotal/local-fallback lookups
        # (backend/risk_fusion.py's OpenSearchThreatIntelCache - never
        # fabricated). `reputation_tier` is a disclosed threshold mapping
        # over VirusTotal's real vendor-detection count, not an
        # authoritative VT field - see risk_fusion.py's own docstring.
        try:
            limit = int(request.args.get("limit", 50))
        except (TypeError, ValueError):
            limit = 50
        limit = max(1, min(limit, 500))
        try:
            offset = int(request.args.get("offset", 0))
        except (TypeError, ValueError):
            offset = 0
        offset = max(0, offset)
        result = live_threat_intel_listing_reader.list(limit=limit, offset=offset)
        return jsonify(result)

    @app.get("/api/threat-intel/matches")
    @require_auth()
    def threat_intel_match_list() -> Any:
        # 2026-12-04: threat-intel matches on real alerts (alert id,
        # detection id, indicator, source, abuse.ch details + links) - see
        # threat_intel_matches.py. Same limit/offset clamping as above.
        try:
            limit = int(request.args.get("limit", 50))
        except (TypeError, ValueError):
            limit = 50
        limit = max(1, min(limit, 500))
        try:
            offset = int(request.args.get("offset", 0))
        except (TypeError, ValueError):
            offset = 0
        offset = max(0, offset)
        rows = threat_intel_matches(arm.list_actions())
        return jsonify({"matches": rows[offset : offset + limit], "total": len(rows)})

    @app.get("/api/honeyfiles")
    @require_auth()
    def honeyfiles() -> Any:
        # Task B1.3 - the 7 known decoy files on airdr-target, reported
        # as a deployed-via-Ansible fact, deliberately NOT a live SSH
        # probe (see backend/honeyfiles.py's own module docstring for
        # the real incident that taught us why - checking a honeypot
        # sets it off). Trigger history is NOT here - that's
        # GET /api/actions' own trigger.file_path field (the raw trigger
        # payload's real name - backend/playbooks.py maps it to
        # "honeyfile_path" only on the AICM case's own campaign-linking
        # context, a separate copy).
        return jsonify({"honeyfiles": live_honeyfile_reader.list_honeyfiles()})

    _DEFAULT_HONEYFILE_CONTENT = (
        "This is a decoy file placed by the AI-RDR honey-file detection "
        "system. Any access to this file is a strong ransomware/insider-"
        "threat indicator.\n"
    )

    @app.post("/api/honeyfiles")
    @require_auth(roles={"administrator"})
    def create_honeyfile() -> Any:
        # Task "remote honeyfile creation" (2026-10-29) - administrator-only
        # (SDD S9.2: "allowing the administrator to configure and
        # integrate"), unlike every other action here which is either
        # analyst-approved or trigger-driven from Wazuh. Writes the file
        # over the SAME SSH channel (arm.controller) ARM's own atomic
        # actions already run against airdr-target - see
        # host_controller.create_honeyfile()'s docstring for why that's the
        # right layer, and backend/honeyfiles.py's module docstring for why
        # this is a genuinely different, safe operation from the "check
        # presence" probe that caused the 2026-10-28 false-positive
        # incident (writing a brand-new file isn't the attacker-
        # indistinguishable action `ls`-ing the watched directories was).
        body: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        path = (body.get("path") or "").strip()
        content = body.get("content") or _DEFAULT_HONEYFILE_CONTENT

        if not path.startswith("/") or ".." in path.split("/"):
            return jsonify({"error": "path must be an absolute path with no '..' segments"}), 400
        if not any(path == d or path.startswith(d + "/") for d in WATCHED_HONEYFILE_DIRS):
            return (
                jsonify(
                    {
                        "error": (
                            "path must be under one of the auditd-watched "
                            f"directories: {WATCHED_HONEYFILE_DIRS}"
                        )
                    }
                ),
                400,
            )
        existing_paths = {entry["path"] for entry in live_honeyfile_reader.list_honeyfiles()}
        if path in existing_paths:
            return jsonify({"error": "a honeyfile already exists at this path"}), 409

        try:
            arm.controller.create_honeyfile("airdr-target", path, content)
        except Exception as exc:  # noqa: BLE001 - same broad-catch convention as actions._run()
            return jsonify({"error": f"remote creation failed: {exc}"}), 502

        deployed_at = honeyfile_now_iso()
        save_custom_honeyfile(path, deployed_at, registry_path=honeyfile_registry_path)
        return jsonify({"path": path, "present": True, "deployed_at": deployed_at}), 201

    @app.put("/api/honeyfiles")
    @require_auth(roles={"administrator"})
    def update_honeyfile() -> Any:
        # Extends "remote honeyfile creation" (2026-10-29) - an "update" is
        # just overwriting an EXISTING decoy's content over the same
        # create_honeyfile() SSH call (tee already overwrites in place;
        # no separate controller method needed). Identified by `path` in
        # the body, not a URL path segment - our paths are full
        # filesystem paths full of slashes, which Flask's own <path:...>
        # converter handles awkwardly (it wouldn't preserve the leading
        # "/" without extra reconstruction); a body field sidesteps that
        # entirely and matches this project's existing convention of
        # putting identifiers in the body for POST (see deny's own
        # denial_reason, never query-string-encoded).
        body: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        path = (body.get("path") or "").strip()
        content = body.get("content") or _DEFAULT_HONEYFILE_CONTENT

        existing = {entry["path"]: entry for entry in live_honeyfile_reader.list_honeyfiles()}
        if path not in existing:
            return jsonify({"error": "no honeyfile exists at this path - create it first"}), 404

        try:
            arm.controller.create_honeyfile("airdr-target", path, content)
        except Exception as exc:  # noqa: BLE001 - same broad-catch convention as actions._run()
            return jsonify({"error": f"remote update failed: {exc}"}), 502

        # deployed_at is untouched by an update - it records when this
        # decoy was first declared/created, not when it was last edited.
        return jsonify(existing[path])

    @app.delete("/api/honeyfiles")
    @require_auth(roles={"administrator"})
    def delete_honeyfile() -> Any:
        # Deletion is only ever allowed for a runtime-created (source=
        # "custom") decoy - never one of the 7 Ansible-declared paths. See
        # backend/honeyfiles.py's module docstring for why: StaticHoneyFile
        # Reader's present=True for those 7 is a declared FACT, never a
        # live check, so deleting the real file out from under it would
        # leave the dashboard reporting a permanently wrong present=True
        # with no way for this system to ever notice.
        body: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        path = (body.get("path") or "").strip()

        if path in KNOWN_HONEYFILE_PATHS:
            return (
                jsonify(
                    {
                        "error": (
                            "cannot delete an Ansible-declared decoy through this API - "
                            "remove it via ansible-devops-staff's setup_airdr_target.yml instead"
                        )
                    }
                ),
                400,
            )
        custom_paths = {
            entry["path"] for entry in load_custom_honeyfiles(honeyfile_registry_path)
        }
        if path not in custom_paths:
            return jsonify({"error": "no honeyfile exists at this path"}), 404

        try:
            arm.controller.delete_honeyfile("airdr-target", path)
        except Exception as exc:  # noqa: BLE001 - same broad-catch convention as actions._run()
            return jsonify({"error": f"remote deletion failed: {exc}"}), 502

        remove_custom_honeyfile(path, registry_path=honeyfile_registry_path)
        return jsonify({"path": path, "deleted": True})

    # ---------------------------------------------------------------------
    # System Control Panel (task-breakdown.md S5.7). Read-only by design -
    # see this task's own scoping note: live-editing the allow-list,
    # safety thresholds, or user roster from the dashboard would reverse
    # an already-deliberate decision elsewhere in this codebase
    # (backend/auth.py's UserStore docstring: dynamic user management is
    # explicitly out of scope; critical_assets.yml/the safety constants
    # below are the same "provisioned once, changed via a real deploy"
    # model). Every route here is administrator-only, same role-gating
    # convention the honeyfile management routes above already use.
    # ---------------------------------------------------------------------

    @app.get("/api/admin/allow-list")
    @require_auth(roles={"administrator"})
    def admin_allow_list() -> Any:
        # arm.allow_list is the SAME dict ARM.handle_trigger() actually
        # checks against (ARM.__init__'s own load_allow_list() call) -
        # this reads the live, in-memory copy, never re-parses
        # critical_assets.yml a second time and risks drifting from it.
        return jsonify({"hosts": arm.allow_list.get("hosts", [])})

    @app.get("/api/admin/config")
    @require_auth(roles={"administrator"})
    def admin_config() -> Any:
        # The real, currently-live values of this project's safety-
        # relevant constants - every one of these is a constructor-time
        # argument today (never live-editable - see this section's own
        # note above), so this is read-only by construction, not just by
        # convention.
        return jsonify(
            {
                "ml_anomaly_threshold": DEFAULT_THRESHOLD,
                "allow_single_signal_containment": arm.allow_single_signal_containment,
                "honeyfile_correlation_window_seconds": arm.honeyfile_correlation_window_seconds,
            }
        )

    @app.get("/api/admin/users")
    @require_auth(roles={"administrator"})
    def admin_users() -> Any:
        # username + role ONLY - never password_hash, not even here.
        # live_user_store.list_all() is read-only (backend/auth.py's
        # UserStore docstring) - this route adds no mutation capability.
        return jsonify(
            {"users": [{"username": u.username, "role": u.role} for u in live_user_store.list_all()]}
        )

    @app.get("/api/alerts/<action_id>/explanation")
    @require_auth()
    def alert_explanation(action_id: str) -> Any:
        # Task B1.5 - real SHAP attribution over the real RF+XGBoost
        # ensemble (backend/shap_explain.py), computed lazily from this
        # action's own stored trigger.ml_detection feature vector -
        # never a fabricated explanation. 404 when the action itself
        # doesn't exist; a real action with no ML-sourced trigger (e.g.
        # a pure honey-file access) returns available=false, not a 404
        # - the action genuinely exists, there's just nothing to explain.
        record = arm.store.get(action_id)
        if record is None:
            return jsonify({"error": "action not found"}), 404
        ml_detection = (record.get("trigger") or {}).get("ml_detection")
        explanation = shap_explain.explain(ml_detection)
        if explanation is None:
            return jsonify({"action_id": action_id, "available": False})
        return jsonify({"action_id": action_id, "available": True, **explanation})

    @app.get("/api/events/stream")
    @require_auth()
    def events_stream() -> Any:
        # Task B0.3. NOT usable via the browser's native EventSource (it
        # can't set an Authorization header) - the dashboard's own
        # consuming hook uses fetch() + manual SSE frame parsing instead
        # (same reason Lumax's own useConversationSSE.ts hook does,
        # per planning/dashboard-implementation-task-breakdown.md's
        # "Realtime approach" section).
        #
        # Wire contract (do not change without updating the frontend's
        # consuming hook to match): each frame is `data: <json>\n\n`
        # where <json> is {"type": "action_created"|"action_updated",
        # "action_id": "<id>"} - no "event:" line, the type lives inside
        # the JSON body. Payload is deliberately minimal - just enough to
        # invalidate a cache entry; the dashboard always refetches the
        # real record via /api/actions or /api/detections, never trusts
        # this payload to carry the full record.
        def generate():
            q = live_event_bus.subscribe()
            try:
                while True:
                    try:
                        event = q.get(timeout=15)
                        yield f"data: {json.dumps(event)}\n\n"
                    except queue.Empty:
                        # Keep-alive comment line (~every 15s) - SSE
                        # comments start with ":" and are ignored by any
                        # conforming client, but keep the connection from
                        # looking dead to the client or an intermediate
                        # proxy.
                        yield ": keep-alive\n\n"
            finally:
                # Always unsubscribe on disconnect (client closed the
                # connection, or the generator was torn down for any
                # other reason) - otherwise this bus leaks one queue per
                # connection forever (see EventBus's own docstring).
                live_event_bus.unsubscribe(q)

        response = Response(generate(), mimetype="text/event-stream")
        response.headers["Cache-Control"] = "no-cache"
        # Disables response buffering on a common reverse-proxy setup
        # (nginx) - harmless no-op everywhere else, and cheap insurance
        # against a "live" stream that's actually buffered in 4-8KB
        # chunks somewhere in front of this process.
        response.headers["X-Accel-Buffering"] = "no"
        return response

    @app.post("/api/ingest/raw-alert")
    def ingest_raw_alert_route() -> Any:
        if live_event_writer is None:
            # No real OpenSearch credential configured (local dev/tests
            # that didn't inject event_writer=) - a clear, immediate 503
            # rather than a deep crash inside process_batch()'s own
            # writer.flush() call. The NEW sibling active-response script
            # (planning/ml-event-driven-architecture-spec.md) never raises
            # on a non-2xx response either way (same never-raise discipline
            # as arm-trigger.py), so this degrades to "this alert's fast
            # path was skipped" - IRDP's poll still catches it later.
            return jsonify({"status": "rejected", "reason": "no event writer configured"}), 503
        alert: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        result = ingest_raw_alert(
            alert,
            live_window_buffer,
            live_event_writer,
            trigger_sender=live_trigger_sender,
            pathpredict_writer=live_pathpredict_writer,
            incident_tracker_store=live_incident_tracker_store,
            host_controller=arm.controller,
            m2_client=live_m2_client,
        )
        status_code = 400 if result.get("status") == "rejected" else 200
        return jsonify(result), status_code

    @app.get("/health")
    def health() -> Any:
        return jsonify({"status": "ok"})

    return app


if __name__ == "__main__":
    flask_app = create_app()
    flask_app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), threaded=True)
