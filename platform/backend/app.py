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
  POST /api/actions/<action_id>/approve  [auth required, any role]
  POST /api/actions/<action_id>/deny     [auth required, any role]
  POST /api/actions/<action_id>/undo     [auth required, any role]
  GET  /api/actions[?status=...]     - list pending/executed/... actions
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
  GET  /api/detections[?limit=&before=] - task "detection feed endpoint"
                                        (B0.1, planning/dashboard-
                                        implementation-task-breakdown.md):
                                        every ML-scored window, not just the
                                        ones that crossed ARM's trigger
                                        threshold - see backend/
                                        detections.py's module docstring.
                                        [auth required, any role]
  GET  /health                           [no auth - liveness check, incl.
                                        this project's own deploy script]
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional

from flask import Flask, current_app, g, jsonify, request
from functools import wraps

from . import aicm
from .aicm import CaseStore, OpenSearchCaseStore
from .arm import ARM, ActionStore, OpenSearchActionStore, OpenSearchResponseAuditWriter, ResponseAuditWriter
from .auth import DEFAULT_USERS_PATH, InMemoryUserStore, UserStore, YamlUserStore, decode_token, issue_token, verify_password
from .detections import DetectionStore, InMemoryDetectionStore, OpenSearchDetectionStore
from .host_controller import HostController, SSHHostController
from .irdp.writer import EventWriter, OpenSearchEventWriter
from .live_ingest import LiveWindowBuffer, ingest_raw_alert
from .m2_client import M2Client, RealM2Client
from .pathpredict import IncidentTrackerStore, OpenSearchIncidentTrackerStore, OpenSearchPathPredictWriter, PathPredictWriter
from .risk_fusion import InProcessTriggerSender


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
    user_store: Optional[UserStore] = None,
    jwt_secret_key: Optional[str] = None,
    **arm_kwargs: Any,
) -> Flask:
    """Build the Flask app. Tests should pass a fake `controller` (see
    backend/tests/fakes.py) and/or an explicit `arm_instance`, and should
    always pass `audit_log_path=`/`allow_list_path=` pointing at a tmp_path so
    test runs don't write into the real backend/ package directory."""
    app = Flask(__name__)

    # Task B0.5 (dashboard auth) - always real/non-None (see each
    # _default_*() helper's own docstring for why).
    app.config["JWT_SECRET_KEY"] = jwt_secret_key or _default_jwt_secret_key()
    live_user_store = user_store or _default_user_store()

    action_store = arm_kwargs.pop("action_store", None) or _default_action_store()
    response_audit_writer = arm_kwargs.pop("response_audit_writer", None) or _default_response_audit_writer()
    arm = arm_instance or ARM(
        controller=controller or _default_controller(),
        action_store=action_store,
        response_audit_writer=response_audit_writer,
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
    live_event_writer = event_writer or _default_event_writer()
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

    @app.post("/api/actions/<action_id>/approve")
    @require_auth()
    def approve(action_id: str) -> Any:
        result = arm.approve(action_id)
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
        result = arm.deny(action_id, denial_reason=body.get("denial_reason"))
        return jsonify(result), 404 if result.get("status") == "not_found" else 200

    @app.post("/api/actions/<action_id>/undo")
    @require_auth()
    def undo(action_id: str) -> Any:
        result = arm.undo(action_id)
        return jsonify(result), 404 if result.get("status") == "not_found" else 200

    @app.get("/api/actions")
    @require_auth()
    def list_actions() -> Any:
        status_filter = request.args.get("status")
        records = arm.list_actions()
        if status_filter:
            records = [r for r in records if r["status"] == status_filter]
        return jsonify({"actions": records})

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
        detections = live_detection_store.list(limit=limit, before=before)
        return jsonify({"detections": detections})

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
