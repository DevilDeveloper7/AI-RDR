"""Flask endpoint integration tests, using FakeHostController via create_app().
No live infra: the Flask test client calls in-process."""

import json

import pytest

from backend.app import create_app
from backend.auth import User, issue_token
from backend.tests.fakes import FakeHostController

TEST_JWT_SECRET_KEY = "test-secret-key-at-least-32-bytes-long-for-this-whole-file"


def _bearer_header(app, role: str = "analyst") -> dict:
    """Task B0.5 (dashboard auth) - mints a throwaway, valid token directly
    against this app's own JWT_SECRET_KEY, without needing a real
    registered user in any UserStore: @require_auth() only ever decodes
    the token and checks its role claim, it never looks the user back up
    in a store. Good enough for every test below that isn't itself
    testing the login flow (test_auth_login_* is)."""
    token = issue_token(User(username="test-user", password_hash="unused", role=role), app.config["JWT_SECRET_KEY"])
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def client(tmp_path):
    controller = FakeHostController()
    app = create_app(
        controller=controller,
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
        honeyfile_registry_path=tmp_path / "custom_honeyfiles.json",
    )
    app.config["TESTING"] = True
    with app.test_client() as c:
        c.fake_controller = controller  # stash for assertions
        # Every existing test in this file (written before task B0.5)
        # calls a now-gated route with no Authorization header at all -
        # rather than touch every one of those call sites, attach a
        # valid token to every request this client ever makes
        # (werkzeug's own environ_base mechanism, merged into every
        # request's WSGI environ). Dedicated auth tests below build their
        # own client instead of using this fixture, specifically to
        # exercise the unauthenticated/invalid-token paths this default
        # would otherwise hide.
        c.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {issue_token(User(username='test-user', password_hash='unused', role='analyst'), TEST_JWT_SECRET_KEY)}"
        yield c


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


def test_trigger_medium_auto_executes(client):
    resp = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e1", "risk_tier": "medium", "process_id": 1},
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["status"] == "executed"
    assert client.fake_controller.calls  # something actually ran


def test_trigger_critical_pending_then_approve(client):
    trigger_resp = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e2", "risk_tier": "critical", "process_id": 2},
    )
    body = trigger_resp.get_json()
    assert body["status"] == "pending_approval"
    action_id = body["action_id"]
    # Only the fast-contain path's own freeze_process ran so far (task
    # "automated process containment") - PB-01's OWN steps are still
    # pending until approve() below.
    calls_before_approve = len(client.fake_controller.calls)

    approve_resp = client.post(f"/api/actions/{action_id}/approve")
    approve_body = approve_resp.get_json()
    assert approve_resp.status_code == 200
    assert approve_body["status"] == "executed"
    assert len(client.fake_controller.calls) > calls_before_approve  # PB-01's own steps actually ran now

    listing = client.get("/api/actions").get_json()["actions"]
    assert any(a["action_id"] == action_id and a["status"] == "executed" for a in listing)


def test_trigger_high_pending_then_deny(client):
    trigger_resp = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e3", "risk_tier": "high", "indicator": "1.2.3.4"},
    )
    action_id = trigger_resp.get_json()["action_id"]

    deny_resp = client.post(f"/api/actions/{action_id}/deny")
    assert deny_resp.get_json()["status"] == "denied"
    assert deny_resp.get_json()["denial_reason"] == "other"  # omitted body -> never guessed
    assert client.fake_controller.calls == []


def test_deny_endpoint_accepts_an_explicit_denial_reason(client):
    """Task 'human-feedback training loop' (2026-10-15) - a dashboard
    would eventually send {"denial_reason": "false_positive"} next to the
    Deny button; confirmed end to end through the real route here."""
    trigger_resp = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e3b", "risk_tier": "high", "indicator": "1.2.3.4"},
    )
    action_id = trigger_resp.get_json()["action_id"]

    deny_resp = client.post(f"/api/actions/{action_id}/deny", json={"denial_reason": "false_positive"})

    assert deny_resp.get_json()["denial_reason"] == "false_positive"
    listing = client.get("/api/actions").get_json()["actions"]
    record = next(a for a in listing if a["action_id"] == action_id)
    assert record["human_decision"] == "denied"
    assert record["denial_reason"] == "false_positive"


def test_undo_endpoint(client):
    # Was a honey-file (PB-04) trigger - switched to a plain critical/PB-01
    # trigger (task "wire-honeyfile-into-fusion", 2026-11-11): PB-04 no
    # longer unconditionally isolates an uncorroborated honey-file access,
    # so it's no longer a reliable vehicle for "prove undo reverses an
    # isolate_host action" - PB-01's isolate_host is unaffected by that
    # change and still unconditional.
    trigger_resp = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e4", "risk_tier": "critical"},
    )
    action_id = trigger_resp.get_json()["action_id"]
    client.post(f"/api/actions/{action_id}/approve")

    undo_resp = client.post(f"/api/actions/{action_id}/undo")
    undo_body = undo_resp.get_json()
    assert undo_resp.status_code == 200
    assert undo_body["status"] == "undone"
    by_action = {r["action"]: r["status"] for r in undo_body["undo_results"]}
    assert by_action["isolate_host"] == "reversed"
    assert by_action["notify_and_open_case"] == "not_reversible"


def test_approve_unknown_action_id_is_404(client):
    resp = client.post("/api/actions/does-not-exist/approve")
    assert resp.status_code == 404
    assert resp.get_json()["status"] == "not_found"


def test_list_actions_filter_by_status(client):
    client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e5", "risk_tier": "medium", "process_id": 5, "signals": ["ml_anomaly", "threat_intel"]},
    )
    client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e6", "risk_tier": "critical", "process_id": 6, "signals": ["ml_anomaly", "threat_intel"]},
    )

    pending = client.get("/api/actions?status=pending_approval").get_json()["actions"]
    executed = client.get("/api/actions?status=executed").get_json()["actions"]
    assert len(pending) == 1  # app-e6's own PB-01 record - still gated
    # app-e5's PB-02 auto-execution, plus app-e6's SEPARATE fast-contain
    # record (task "automated process containment") - two, not one.
    assert len(executed) == 2


def test_list_detections_empty_by_default(client):
    """No detection_store= injected and no ML_DETECTIONS_READ_OPENSEARCH_*
    env vars - create_app() must fall back to an always-empty
    InMemoryDetectionStore (never a 500/503 on this read path)."""
    resp = client.get("/api/detections")
    assert resp.status_code == 200
    assert resp.get_json() == {"detections": []}


def test_list_detections_returns_injected_store_contents(tmp_path):
    from backend.app import create_app
    from backend.detections import InMemoryDetectionStore
    from backend.tests.fakes import FakeHostController

    store = InMemoryDetectionStore()
    store.add({"@timestamp": "2026-10-15T10:00:00+00:00", "host_id": "airdr-target", "anomaly_score": 0.2})
    store.add({"@timestamp": "2026-10-15T10:00:05+00:00", "host_id": "airdr-target", "anomaly_score": 0.9})

    app = create_app(
        controller=FakeHostController(),
        detection_store=store,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.get("/api/detections", headers=_bearer_header(app))
        body = resp.get_json()

    assert resp.status_code == 200
    assert [d["anomaly_score"] for d in body["detections"]] == [0.9, 0.2]


def test_list_detections_clamps_limit_to_sane_range(tmp_path):
    """A client-supplied limit must never reach the store unclamped - a
    request for size=10_000_000 would otherwise be passed straight
    through to whatever backs the store (an OpenSearch `size`, in the
    real implementation)."""
    from backend.app import create_app
    from backend.detections import DetectionStore
    from backend.tests.fakes import FakeHostController

    class _RecordingDetectionStore(DetectionStore):
        def __init__(self):
            self.seen_limit = None

        def list(self, limit=50, before=None, host_id=None):
            self.seen_limit = limit
            return []

    store = _RecordingDetectionStore()
    app = create_app(
        controller=FakeHostController(),
        detection_store=store,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        headers = _bearer_header(app)
        c.get("/api/detections?limit=10000000", headers=headers)
        assert store.seen_limit == 500  # clamped to the max

        c.get("/api/detections?limit=not-a-number", headers=headers)
        assert store.seen_limit == 50  # invalid value -> the default, not a 400

        c.get("/api/detections?limit=10", headers=headers)
        assert store.seen_limit == 10


def test_list_detections_passes_before_cursor_through(tmp_path):
    from backend.app import create_app
    from backend.detections import DetectionStore
    from backend.tests.fakes import FakeHostController

    class _RecordingDetectionStore(DetectionStore):
        def __init__(self):
            self.seen_before = "unset"

        def list(self, limit=50, before=None, host_id=None):
            self.seen_before = before
            return []

    store = _RecordingDetectionStore()
    app = create_app(
        controller=FakeHostController(),
        detection_store=store,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        headers = _bearer_header(app)
        # query_string=, not a hand-built "?before=..." string: an ISO
        # timestamp's "+00:00" UTC offset must be percent-encoded in a
        # query string (a literal "+" means "space" there) - werkzeug's
        # query_string= dict does this correctly; a real client/frontend
        # must do the same (found live writing this exact test: a raw
        # "+00:00" in the URL silently arrived as " 00:00" server-side).
        c.get("/api/detections", query_string={"before": "2026-10-15T10:00:00+00:00"}, headers=headers)
        assert store.seen_before == "2026-10-15T10:00:00+00:00"

        c.get("/api/detections", headers=headers)
        assert store.seen_before is None


def test_default_detection_store_none_without_env_vars(monkeypatch):
    from backend.app import _default_detection_store

    monkeypatch.delenv("ML_DETECTIONS_READ_OPENSEARCH_HOST", raising=False)
    monkeypatch.delenv("ML_DETECTIONS_READ_OPENSEARCH_USER", raising=False)
    monkeypatch.delenv("ML_DETECTIONS_READ_OPENSEARCH_PASSWORD", raising=False)
    assert _default_detection_store() is None


def test_default_detection_store_built_when_env_vars_present(monkeypatch):
    from backend.app import _default_detection_store
    from backend.detections import OpenSearchDetectionStore

    monkeypatch.setenv("ML_DETECTIONS_READ_OPENSEARCH_HOST", "airdr-siem.example")
    monkeypatch.setenv("ML_DETECTIONS_READ_OPENSEARCH_USER", "ml-detections-reader")
    monkeypatch.setenv("ML_DETECTIONS_READ_OPENSEARCH_PASSWORD", "secret")
    store = _default_detection_store()
    assert isinstance(store, OpenSearchDetectionStore)
    assert store.host == "airdr-siem.example"


def test_list_pathpredict_empty_by_default(client):
    """No pathpredict_reader= injected and no PATHPREDICT_READ_OPENSEARCH_*
    env vars - create_app() must fall back to an always-empty
    InMemoryPathPredictReader (never a 500/503 on this read path)."""
    resp = client.get("/api/pathpredict")
    assert resp.status_code == 200
    assert resp.get_json() == {"predictions": []}


def test_list_pathpredict_returns_injected_reader_contents(tmp_path):
    from backend.app import create_app
    from backend.pathpredict import InMemoryPathPredictReader
    from backend.tests.fakes import FakeHostController

    reader = InMemoryPathPredictReader()
    reader.add(
        {
            "@timestamp": "2026-11-11T10:00:00+00:00",
            "host_id": "airdr-target",
            "process_id": 1234,
            "lead": 1,
            "topk": 3,
            "targets": [{"path": "/srv/finance/a.docx", "riskPct": 80, "conf": 0.9, "eta": 5, "state": "pending"}],
        }
    )
    reader.add(
        {
            "@timestamp": "2026-11-11T10:00:05+00:00",
            "host_id": "airdr-target",
            "process_id": 1234,
            "lead": 2,
            "topk": 3,
            "targets": [{"path": "/srv/finance/b.docx", "riskPct": 85, "conf": 0.92, "eta": 3, "state": "pending"}],
        }
    )

    app = create_app(
        controller=FakeHostController(),
        pathpredict_reader=reader,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.get("/api/pathpredict", headers=_bearer_header(app))
        body = resp.get_json()

    assert resp.status_code == 200
    # Most recent first, same convention /api/detections already uses.
    assert [p["lead"] for p in body["predictions"]] == [2, 1]


def test_list_pathpredict_clamps_limit_to_sane_range(tmp_path):
    from backend.app import create_app
    from backend.pathpredict import PathPredictReader
    from backend.tests.fakes import FakeHostController

    class _RecordingPathPredictReader(PathPredictReader):
        def __init__(self):
            self.seen_limit = None

        def list(self, limit=50, host_id=None):
            self.seen_limit = limit
            return []

    reader = _RecordingPathPredictReader()
    app = create_app(
        controller=FakeHostController(),
        pathpredict_reader=reader,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        headers = _bearer_header(app)
        c.get("/api/pathpredict?limit=10000000", headers=headers)
        assert reader.seen_limit == 500  # clamped to the max

        c.get("/api/pathpredict?limit=not-a-number", headers=headers)
        assert reader.seen_limit == 50  # invalid value -> the default, not a 400

        c.get("/api/pathpredict?limit=10", headers=headers)
        assert reader.seen_limit == 10


def test_list_pathpredict_filters_by_host_id(tmp_path):
    from backend.app import create_app
    from backend.pathpredict import InMemoryPathPredictReader
    from backend.tests.fakes import FakeHostController

    reader = InMemoryPathPredictReader()
    reader.add({"@timestamp": "2026-11-11T10:00:00+00:00", "host_id": "airdr-target", "lead": 1})
    reader.add({"@timestamp": "2026-11-11T10:00:05+00:00", "host_id": "airdr-siem", "lead": 2})

    app = create_app(
        controller=FakeHostController(),
        pathpredict_reader=reader,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.get("/api/pathpredict", query_string={"host_id": "airdr-target"}, headers=_bearer_header(app))
        body = resp.get_json()

    assert [p["lead"] for p in body["predictions"]] == [1]


def test_default_pathpredict_reader_none_without_env_vars(monkeypatch):
    from backend.app import _default_pathpredict_reader

    monkeypatch.delenv("PATHPREDICT_READ_OPENSEARCH_HOST", raising=False)
    monkeypatch.delenv("PATHPREDICT_READ_OPENSEARCH_USER", raising=False)
    monkeypatch.delenv("PATHPREDICT_READ_OPENSEARCH_PASSWORD", raising=False)
    assert _default_pathpredict_reader() is None


def test_default_pathpredict_reader_built_when_env_vars_present(monkeypatch):
    from backend.app import _default_pathpredict_reader
    from backend.pathpredict import OpenSearchPathPredictReader

    monkeypatch.setenv("PATHPREDICT_READ_OPENSEARCH_HOST", "airdr-siem.example")
    monkeypatch.setenv("PATHPREDICT_READ_OPENSEARCH_USER", "pathpredict-reader")
    monkeypatch.setenv("PATHPREDICT_READ_OPENSEARCH_PASSWORD", "secret")
    reader = _default_pathpredict_reader()
    assert isinstance(reader, OpenSearchPathPredictReader)
    assert reader.host == "airdr-siem.example"


def test_default_action_store_none_without_env_vars(monkeypatch):
    """create_app() must fall back to InMemoryActionStore (via ARM's own
    default) when the AIRDR_OPENSEARCH_* env vars aren't set - local
    dev/tests should never need real OpenSearch credentials."""
    from backend.app import _default_action_store

    monkeypatch.delenv("AIRDR_OPENSEARCH_HOST", raising=False)
    monkeypatch.delenv("AIRDR_OPENSEARCH_USER", raising=False)
    monkeypatch.delenv("AIRDR_OPENSEARCH_PASSWORD", raising=False)
    assert _default_action_store() is None


def test_default_action_store_built_when_env_vars_present(monkeypatch):
    from backend.app import _default_action_store
    from backend.arm import OpenSearchActionStore

    monkeypatch.setenv("AIRDR_OPENSEARCH_HOST", "airdr-siem.example")
    monkeypatch.setenv("AIRDR_OPENSEARCH_USER", "irdp-writer")
    monkeypatch.setenv("AIRDR_OPENSEARCH_PASSWORD", "secret")
    store = _default_action_store()
    assert isinstance(store, OpenSearchActionStore)
    assert store.host == "airdr-siem.example"


def test_create_app_uses_explicit_action_store_over_env(monkeypatch, tmp_path):
    """A test (or a caller) passing action_store= explicitly must win over
    whatever the environment says - app.py pops it out of arm_kwargs rather
    than double-passing it to ARM()."""
    from backend.app import create_app
    from backend.arm import InMemoryActionStore
    from backend.tests.fakes import FakeHostController

    monkeypatch.setenv("AIRDR_OPENSEARCH_HOST", "should-not-be-used.example")
    monkeypatch.setenv("AIRDR_OPENSEARCH_USER", "x")
    monkeypatch.setenv("AIRDR_OPENSEARCH_PASSWORD", "y")

    explicit_store = InMemoryActionStore()
    app = create_app(
        controller=FakeHostController(),
        action_store=explicit_store,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    assert app.config["ARM"].store is explicit_store


def test_default_case_store_none_without_env_vars(monkeypatch):
    """_default_case_store() (task 4.6 Phase B) must mirror
    _default_action_store()'s exact fallback shape: None when the
    AICM_OPENSEARCH_* env vars aren't set, so local dev/tests never need
    real OpenSearch credentials for AICM either."""
    from backend.app import _default_case_store

    monkeypatch.delenv("AICM_OPENSEARCH_HOST", raising=False)
    monkeypatch.delenv("AICM_OPENSEARCH_USER", raising=False)
    monkeypatch.delenv("AICM_OPENSEARCH_PASSWORD", raising=False)
    assert _default_case_store() is None


def test_default_case_store_built_when_env_vars_present(monkeypatch):
    from backend.app import _default_case_store
    from backend.aicm import OpenSearchCaseStore

    monkeypatch.setenv("AICM_OPENSEARCH_HOST", "airdr-siem.example")
    monkeypatch.setenv("AICM_OPENSEARCH_USER", "aicm-case-store")
    monkeypatch.setenv("AICM_OPENSEARCH_PASSWORD", "secret")
    store = _default_case_store()
    assert isinstance(store, OpenSearchCaseStore)
    assert store.host == "airdr-siem.example"


def test_create_app_wires_explicit_case_store_into_aicm_default(tmp_path):
    """create_app()'s case_store= argument must actually reach AICM's
    process-wide default - the seam backend.actions.notify_and_open_case()/
    backend.arm.ARM._execute() both read implicitly (see backend/aicm.py's
    module docstring for why there's no constructor to thread this through
    instead). Exercised end to end via a real /api/arm/trigger call, not
    just checking the store object was passed somewhere."""
    from backend import aicm
    from backend.app import create_app
    from backend.tests.fakes import FakeHostController

    explicit_store = aicm.InMemoryCaseStore()
    app = create_app(
        controller=FakeHostController(),
        case_store=explicit_store,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.post(
            "/api/arm/trigger",
            json={"host": "airdr-target", "entity": "app-e7", "risk_tier": "medium", "process_id": 7},
        )
        assert resp.status_code == 200

    # the case notify_and_open_case() created landed in explicit_store, not
    # whatever conftest.py's autouse fixture had set as the default before
    # create_app() ran.
    assert len(explicit_store.all()) == 1
    assert aicm.get_default_store() is explicit_store


def test_default_response_audit_writer_none_without_env_vars(monkeypatch):
    """_default_response_audit_writer() (task 4.1 Phase B) must mirror
    _default_action_store()/_default_case_store()'s exact fallback shape:
    None when the RESPONSE_AUDIT_OPENSEARCH_* env vars aren't set."""
    from backend.app import _default_response_audit_writer

    monkeypatch.delenv("RESPONSE_AUDIT_OPENSEARCH_HOST", raising=False)
    monkeypatch.delenv("RESPONSE_AUDIT_OPENSEARCH_USER", raising=False)
    monkeypatch.delenv("RESPONSE_AUDIT_OPENSEARCH_PASSWORD", raising=False)
    assert _default_response_audit_writer() is None


def test_default_response_audit_writer_built_when_env_vars_present(monkeypatch):
    from backend.app import _default_response_audit_writer
    from backend.arm import OpenSearchResponseAuditWriter

    monkeypatch.setenv("RESPONSE_AUDIT_OPENSEARCH_HOST", "airdr-siem.example")
    monkeypatch.setenv("RESPONSE_AUDIT_OPENSEARCH_USER", "response-audit-writer")
    monkeypatch.setenv("RESPONSE_AUDIT_OPENSEARCH_PASSWORD", "secret")
    writer = _default_response_audit_writer()
    assert isinstance(writer, OpenSearchResponseAuditWriter)
    assert writer.host == "airdr-siem.example"


def test_create_app_wires_explicit_response_audit_writer_into_arm(tmp_path):
    """create_app()'s response_audit_writer= override must actually reach
    the ARM instance it builds - exercised end to end via a real
    /api/arm/trigger call, mirroring the case_store= wiring test above."""
    from unittest.mock import MagicMock

    from backend.app import create_app
    from backend.tests.fakes import FakeHostController

    fake_writer = MagicMock()
    app = create_app(
        controller=FakeHostController(),
        response_audit_writer=fake_writer,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.post(
            "/api/arm/trigger",
            json={"host": "airdr-target", "entity": "app-e8", "risk_tier": "medium", "process_id": 8},
        )
        assert resp.status_code == 200

    assert app.config["ARM"].audit.response_audit_writer is fake_writer
    # a real PB-02 auto-execute writes at least playbook_selected +
    # playbook_executed events - both must have reached the real writer.
    assert fake_writer.write.call_count >= 2


# ---------------------------------------------------------------------------
# PathPredict/M2 on the fast path (task "PathPredict/M2 on the fast path",
# 2026-10-15) - _default_*() env-var gating, mirroring every other
# _default_*() helper's own test convention exactly, plus one real
# HTTP-level integration test proving create_app()'s wiring actually
# reaches the live /api/ingest/raw-alert route (the full, deterministic
# PathPredict/host_controller proof already lives in
# test_live_ingest.py::test_ingest_raw_alert_wires_pathpredict_on_the_fast_path
# - M2 is the cleaner HTTP-level case since it activates unconditionally,
# independent of risk_tier/trigger_sender, so it doesn't need a forced
# threat-intel match the route itself has no seam for).
# ---------------------------------------------------------------------------


def test_default_pathpredict_writer_none_without_env_vars(monkeypatch):
    from backend.app import _default_pathpredict_writer

    monkeypatch.delenv("PATHPREDICT_OPENSEARCH_HOST", raising=False)
    monkeypatch.delenv("PATHPREDICT_OPENSEARCH_USER", raising=False)
    monkeypatch.delenv("PATHPREDICT_OPENSEARCH_PASSWORD", raising=False)
    assert _default_pathpredict_writer() is None


def test_default_pathpredict_writer_built_when_env_vars_present(monkeypatch):
    from backend.app import _default_pathpredict_writer
    from backend.pathpredict import OpenSearchPathPredictWriter

    monkeypatch.setenv("PATHPREDICT_OPENSEARCH_HOST", "airdr-siem.example")
    monkeypatch.setenv("PATHPREDICT_OPENSEARCH_USER", "pathpredict-writer")
    monkeypatch.setenv("PATHPREDICT_OPENSEARCH_PASSWORD", "secret")
    writer = _default_pathpredict_writer()
    assert isinstance(writer, OpenSearchPathPredictWriter)
    assert writer.host == "airdr-siem.example"


def test_default_incident_tracker_store_none_without_env_vars(monkeypatch):
    from backend.app import _default_incident_tracker_store

    monkeypatch.delenv("PATHPREDICT_OPENSEARCH_HOST", raising=False)
    monkeypatch.delenv("PATHPREDICT_OPENSEARCH_USER", raising=False)
    monkeypatch.delenv("PATHPREDICT_OPENSEARCH_PASSWORD", raising=False)
    assert _default_incident_tracker_store() is None


def test_default_incident_tracker_store_built_when_env_vars_present(monkeypatch):
    from backend.app import _default_incident_tracker_store
    from backend.pathpredict import OpenSearchIncidentTrackerStore

    monkeypatch.setenv("PATHPREDICT_OPENSEARCH_HOST", "airdr-siem.example")
    monkeypatch.setenv("PATHPREDICT_OPENSEARCH_USER", "pathpredict-writer")
    monkeypatch.setenv("PATHPREDICT_OPENSEARCH_PASSWORD", "secret")
    store = _default_incident_tracker_store()
    assert isinstance(store, OpenSearchIncidentTrackerStore)
    assert store.host == "airdr-siem.example"


def test_default_m2_client_none_without_env_var(monkeypatch):
    """M2 is the one _default_*() helper gated on a single env var, not an
    OpenSearch credential triple - see _default_m2_client()'s own comment
    for why no hardcoded default URL is used here (unlike run_irdp.py's
    own oneshot-process convention)."""
    from backend.app import _default_m2_client

    monkeypatch.delenv("M2_BASE_URL", raising=False)
    assert _default_m2_client() is None


def test_default_m2_client_built_when_env_var_present(monkeypatch):
    from backend.app import _default_m2_client
    from backend.m2_client import RealM2Client

    monkeypatch.setenv("M2_BASE_URL", "http://127.0.0.1:8000")
    client = _default_m2_client()
    assert isinstance(client, RealM2Client)
    assert client.base_url == "http://127.0.0.1:8000"


def test_create_app_wires_explicit_m2_client_into_the_live_ingest_route(tmp_path):
    """create_app()'s m2_client= override must actually reach the
    /api/ingest/raw-alert route - exercised end to end via a real HTTP
    call, mirroring the response_audit_writer= wiring test above. M2
    activates unconditionally (independent of risk_tier), so this is
    deterministic with no forced threat-intel match needed."""
    from backend.m2_client import M2Result
    from backend.tests.fakes import FakeM2Client

    alerting_result = M2Result(
        prediction="ransomware",
        ransomware_probability=0.91,
        threshold=0.5,
        alert=True,
        model_name="m2-test",
        feature_version="test-1.0",
        explanation=["high entropy"],
    )
    m2_client = FakeM2Client(alerting_result)

    app = create_app(
        controller=FakeHostController(),
        m2_client=m2_client,
        event_writer=None,  # exercises the "no OpenSearch configured" 503 path below instead
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.post("/api/ingest/raw-alert", json={"timestamp": "2026-10-15T09:00:00.000+0000"})

    # No real event_writer configured - the route must reject cleanly
    # (503), same documented behavior ingest_raw_alert_route() already
    # has, rather than ever reach m2_client at all.
    assert resp.status_code == 503
    assert m2_client.calls == []


def test_create_app_wires_explicit_m2_client_and_event_writer_into_the_live_ingest_route(tmp_path):
    """The real, full wiring proof: an explicit event_writer= override too,
    so the route actually runs process_batch() and M2 genuinely gets
    called and its result lands on the written ml-detections document."""
    from backend.m2_client import M2Result
    from backend.tests.fakes import FakeEventWriter, FakeM2Client

    alerting_result = M2Result(
        prediction="ransomware",
        ransomware_probability=0.91,
        threshold=0.5,
        alert=True,
        model_name="m2-test",
        feature_version="test-1.0",
        explanation=["high entropy"],
    )
    m2_client = FakeM2Client(alerting_result)
    fake_writer = FakeEventWriter()

    app = create_app(
        controller=FakeHostController(),
        m2_client=m2_client,
        event_writer=fake_writer,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    alert = {
        "id": "alert-1",
        "timestamp": "2026-10-15T09:00:00.000+0000",
        "agent": {"id": "001", "name": "airdr-target", "ip": "10.20.0.64"},
        "rule": {"id": "100100"},
        "data": {"audit": {"syscall": "1", "key": "airdr_honeyfile_access", "pid": "4321", "file": {"name": "/srv/finance/Q4_Budget.xlsx"}}},
    }
    with app.test_client() as c:
        resp = c.post("/api/ingest/raw-alert", json=alert)

    assert resp.status_code == 200
    assert resp.get_json()["status"] == "scored"
    assert len(m2_client.calls) == 1
    assert len(fake_writer.ml_detections) == 1
    assert fake_writer.ml_detections[0]["m2"]["prediction"] == "ransomware"


# ---------------------------------------------------------------------------
# Dashboard auth (task B0.5; SDD S9.2's RBAC requirement) - the HTTP-level
# round trip (login, the gating decorator, the scope boundary around
# service-to-service routes). backend/tests/test_auth.py covers auth.py's
# own pure logic in isolation; this section is specifically about what a
# real HTTP request sees.
# ---------------------------------------------------------------------------


def _app_with_one_user(tmp_path, *, role: str = "analyst"):
    from backend.auth import InMemoryUserStore, User, hash_password

    user_store = InMemoryUserStore()
    user_store.add(User(username="alice", password_hash=hash_password("correct-password"), role=role))
    app = create_app(
        controller=FakeHostController(),
        user_store=user_store,
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    return app


def test_login_succeeds_with_correct_credentials_and_returns_a_usable_token(tmp_path):
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        login_resp = c.post("/api/auth/login", json={"username": "alice", "password": "correct-password"})
        assert login_resp.status_code == 200
        body = login_resp.get_json()
        assert body["username"] == "alice"
        assert body["role"] == "analyst"
        token = body["token"]

        # The token this endpoint issued must actually work against a real
        # gated route, not just look plausible.
        me_resp = c.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me_resp.status_code == 200
        assert me_resp.get_json() == {"username": "alice", "role": "analyst"}


def test_login_rejects_wrong_password(tmp_path):
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        resp = c.post("/api/auth/login", json={"username": "alice", "password": "wrong-password"})
        assert resp.status_code == 401
        assert "token" not in resp.get_json()


def test_login_rejects_unknown_username(tmp_path):
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        resp = c.post("/api/auth/login", json={"username": "nobody", "password": "anything"})
        assert resp.status_code == 401


def test_login_error_message_is_identical_for_wrong_password_and_unknown_username(tmp_path):
    """Must never disclose which half was wrong (standard practice, avoids
    username enumeration via a response difference)."""
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        wrong_password = c.post("/api/auth/login", json={"username": "alice", "password": "wrong"}).get_json()
        unknown_user = c.post("/api/auth/login", json={"username": "nobody", "password": "wrong"}).get_json()
        assert wrong_password == unknown_user


def test_login_rejects_missing_fields(tmp_path):
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        assert c.post("/api/auth/login", json={}).status_code == 401
        assert c.post("/api/auth/login", json={"username": "alice"}).status_code == 401


def test_gated_route_rejects_a_request_with_no_authorization_header(tmp_path):
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        resp = c.get("/api/actions")
        assert resp.status_code == 401


def test_gated_route_rejects_a_malformed_authorization_header(tmp_path):
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        resp = c.get("/api/actions", headers={"Authorization": "NotBearer sometoken"})
        assert resp.status_code == 401


def test_gated_route_rejects_an_invalid_token(tmp_path):
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        resp = c.get("/api/actions", headers={"Authorization": "Bearer not-a-real-token"})
        assert resp.status_code == 401


def test_gated_route_rejects_a_token_signed_with_a_different_secret(tmp_path):
    from backend.auth import User, issue_token

    app = _app_with_one_user(tmp_path)
    token = issue_token(User(username="alice", password_hash="x", role="analyst"), "a-totally-different-secret-key-also-32-bytes-long")
    with app.test_client() as c:
        resp = c.get("/api/actions", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 401


def test_gated_route_accepts_a_valid_token(tmp_path):
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        token = c.post("/api/auth/login", json={"username": "alice", "password": "correct-password"}).get_json()["token"]
        resp = c.get("/api/actions", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200


def test_every_dashboard_facing_route_requires_auth(tmp_path):
    """Every route backend/app.py's own docstring documents as "auth
    required" must actually 401 with no token - a single, explicit
    regression test over the whole gated surface, rather than trusting
    each route's own docstring comment is accurate."""
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        assert c.get("/api/actions").status_code == 401
        assert c.get("/api/detections").status_code == 401
        assert c.post("/api/actions/some-id/approve").status_code == 401
        assert c.post("/api/actions/some-id/deny").status_code == 401
        assert c.post("/api/actions/some-id/undo").status_code == 401
        assert c.get("/api/auth/me").status_code == 401
        assert c.get("/api/dashboard/summary").status_code == 401
        assert c.get("/api/events/stream").status_code == 401


def test_service_to_service_routes_never_require_auth(tmp_path):
    """The deliberate scope boundary (backend/auth.py's own module
    docstring): /api/arm/trigger, /api/ingest/raw-alert, and /health must
    keep working with NO Authorization header at all - gating them would
    break the live Wazuh active-response pipeline and this project's own
    deploy-script health check."""
    app = _app_with_one_user(tmp_path)
    with app.test_client() as c:
        trigger_resp = c.post(
            "/api/arm/trigger",
            json={"host": "airdr-target", "entity": "app-e9", "risk_tier": "low", "process_id": 9},
        )
        assert trigger_resp.status_code == 200

        ingest_resp = c.post("/api/ingest/raw-alert", json={"timestamp": "2026-10-15T09:00:00.000+0000"})
        assert ingest_resp.status_code in (200, 503)  # 503 = no event writer configured, not a 401

        assert c.get("/health").status_code == 200


def test_default_user_store_is_empty_when_no_users_file_configured(monkeypatch, tmp_path):
    """Points AIRDR_USERS_FILE at a path that doesn't exist - must fall
    back to an empty InMemoryUserStore (nobody can log in), the safe
    deny-by-default direction, never a crash."""
    from backend.app import _default_user_store

    monkeypatch.setenv("AIRDR_USERS_FILE", str(tmp_path / "does_not_exist.yml"))
    store = _default_user_store()
    assert store.get("anyone") is None


def test_default_jwt_secret_key_uses_env_var_when_set(monkeypatch):
    from backend.app import _default_jwt_secret_key

    monkeypatch.setenv("JWT_SECRET_KEY", "a-real-persisted-secret")
    assert _default_jwt_secret_key() == "a-real-persisted-secret"


def test_default_jwt_secret_key_generates_a_random_fallback_when_unset(monkeypatch):
    from backend.app import _default_jwt_secret_key

    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    first = _default_jwt_secret_key()
    second = _default_jwt_secret_key()
    assert len(first) >= 32
    assert first != second  # genuinely random, not a fixed fallback value


# ---------------------------------------------------------------------------
# /api/actions filtering + pagination (task B0.2; planning/dashboard-
# implementation-task-breakdown.md). Real design contract: the Figma
# Alerts screen's filter bar (Severity/Detection type/Response state/
# Host/Time range + search + "Showing 1-20 of 80" pagination) - see
# dashboard-vs-backend-gap.md's "Alerts" section and this route's own
# comment block for the exact field mapping.
# ---------------------------------------------------------------------------


def _triggered_action(client, *, entity, risk_tier, signals, host="airdr-target", indicator=None):
    payload = {"host": host, "entity": entity, "risk_tier": risk_tier, "signals": signals}
    if indicator is not None:
        payload["indicator"] = indicator
    resp = client.post("/api/arm/trigger", json=payload)
    return resp.get_json()["action_id"]


def test_list_actions_response_includes_a_total_count(client):
    _triggered_action(client, entity="b02-e1", risk_tier="medium", signals=["ml_anomaly"])
    _triggered_action(client, entity="b02-e2", risk_tier="critical", signals=["ml_anomaly", "threat_intel"], indicator="1.2.3.4")

    body = client.get("/api/actions").get_json()

    assert body["total"] == 2
    assert len(body["actions"]) == 2


def test_list_actions_filters_by_risk_tier(client):
    medium_id = _triggered_action(client, entity="b02-e3", risk_tier="medium", signals=["ml_anomaly"])
    _triggered_action(client, entity="b02-e4", risk_tier="critical", signals=["ml_anomaly", "threat_intel"], indicator="1.2.3.4")

    body = client.get("/api/actions?risk_tier=medium").get_json()

    assert body["total"] == 1
    assert body["actions"][0]["action_id"] == medium_id


def test_list_actions_shows_high_for_an_uncorroborated_honeyfile_trigger(client):
    # Real gap found live 2026-10-29 (fixed 2026-11-07): the stored
    # trigger never has a literal risk_tier for a honeyfile signal, so the
    # dashboard's SeverityBadge (reads action.trigger.risk_tier directly,
    # no frontend change made for either fix) used to show a blank "-"
    # instead of a severity. Task "wire-honeyfile-into-fusion" (2026-11-11)
    # changed WHICH severity a bare, uncorroborated honey-file trigger
    # gets: "high", not the old flat "critical" - see
    # arm.effective_risk_tier()'s own docstring. This app-level ARM
    # instance has no detection_store wired in, so there is never a
    # PID-bearing signal to correlate against here - containment_eligible
    # is always False on this path, by design.
    honeyfile_id = client.post(
        "/api/arm/trigger", json={"host": "airdr-target", "entity": "b04-h2", "signals": ["honeyfile"]}
    ).get_json()["action_id"]

    listing = client.get("/api/actions").get_json()["actions"]
    record = next(a for a in listing if a["action_id"] == honeyfile_id)
    assert record["trigger"]["risk_tier"] == "high"


def test_list_actions_risk_tier_filter_matches_uncorroborated_honeyfile_triggers_as_high(client):
    honeyfile_id = client.post(
        "/api/arm/trigger", json={"host": "airdr-target", "entity": "b04-h3", "signals": ["honeyfile"]}
    ).get_json()["action_id"]
    _triggered_action(client, entity="b04-h4", risk_tier="medium", signals=["ml_anomaly"])

    body = client.get("/api/actions?risk_tier=high").get_json()

    assert {a["action_id"] for a in body["actions"]} == {honeyfile_id}


def test_normalizing_risk_tier_for_display_does_not_mutate_the_stored_record(client):
    # The ActionStore returns live references (InMemoryActionStore.all()/
    # get()) - list_actions() must build a copy for the response, never
    # mutate the stored trigger dict in place, or a later approve()/
    # deny()/undo() lookup by the same action_id would see the faked
    # "high" value baked in as if it were real stored data.
    honeyfile_id = client.post(
        "/api/arm/trigger", json={"host": "airdr-target", "entity": "b04-h5", "signals": ["honeyfile"]}
    ).get_json()["action_id"]

    client.get("/api/actions")  # first read - this is what used to risk mutating the stored dict

    listing = client.get("/api/actions").get_json()["actions"]
    record = next(a for a in listing if a["action_id"] == honeyfile_id)
    # Still correctly derived on the SECOND read too - would still pass
    # even with the bug (it's a derived value either way), so the real
    # assertion is against the underlying store directly, below.
    assert record["trigger"]["risk_tier"] == "high"
    stored = client.application.config["ARM"].store.get(honeyfile_id)
    assert "risk_tier" not in stored["trigger"]


def test_list_actions_filters_by_signal_detection_type(client):
    """Severity/Detection-type dropdown mapping - "signal" filters on
    trigger.signals containing the given value (e.g. "ml_anomaly" vs
    "honeyfile" - a real honey-file-sourced trigger's own flat payload
    shape, via the honeyfile active-response path, not exercised via
    /api/arm/trigger in this test, but the filter logic is identical:
    membership in the trigger's own signals list)."""
    ml_id = _triggered_action(client, entity="b02-e5", risk_tier="medium", signals=["ml_anomaly"])
    intel_id = _triggered_action(client, entity="b02-e6", risk_tier="critical", signals=["ml_anomaly", "threat_intel"], indicator="1.2.3.4")

    ml_only = client.get("/api/actions?signal=ml_anomaly").get_json()
    assert {a["action_id"] for a in ml_only["actions"]} == {ml_id, intel_id}

    intel_only = client.get("/api/actions?signal=threat_intel").get_json()
    assert {a["action_id"] for a in intel_only["actions"]} == {intel_id}


def test_list_actions_filters_by_host(client):
    a1 = _triggered_action(client, entity="b02-e7", risk_tier="medium", signals=["ml_anomaly"], host="airdr-target")
    _triggered_action(client, entity="b02-e8", risk_tier="medium", signals=["ml_anomaly"], host="airdr-other-host")

    body = client.get("/api/actions?host=airdr-target").get_json()

    assert body["total"] == 1
    assert body["actions"][0]["action_id"] == a1


def test_list_actions_filters_by_time_range(client, monkeypatch):
    """since/until compared as plain ISO-8601 strings against created_at -
    exercised here by directly manipulating created_at on stored records
    (via a second trigger call at a controlled offset would need real
    sleep; patching actions.now_iso() keeps this test fast and exact)."""
    import backend.actions as actions_module

    monkeypatch.setattr(actions_module, "now_iso", lambda: "2026-01-01T00:00:00+00:00")
    early_id = _triggered_action(client, entity="b02-e9", risk_tier="medium", signals=["ml_anomaly"])

    monkeypatch.setattr(actions_module, "now_iso", lambda: "2026-06-01T00:00:00+00:00")
    late_id = _triggered_action(client, entity="b02-e10", risk_tier="medium", signals=["ml_anomaly"])

    since_only = client.get("/api/actions?since=2026-03-01T00:00:00+00:00").get_json()
    assert {a["action_id"] for a in since_only["actions"]} == {late_id}

    until_only = client.get("/api/actions?until=2026-03-01T00:00:00+00:00").get_json()
    assert {a["action_id"] for a in until_only["actions"]} == {early_id}


def test_list_actions_search_matches_entity_host_or_action_id(client):
    needle_id = _triggered_action(client, entity="b02-findme-entity", risk_tier="medium", signals=["ml_anomaly"])
    _triggered_action(client, entity="b02-unrelated", risk_tier="medium", signals=["ml_anomaly"])

    body = client.get("/api/actions?search=findme").get_json()

    assert body["total"] == 1
    assert body["actions"][0]["action_id"] == needle_id


def test_list_actions_search_is_case_insensitive(client):
    needle_id = _triggered_action(client, entity="b02-FindMe-entity", risk_tier="medium", signals=["ml_anomaly"])

    body = client.get("/api/actions?search=findme").get_json()

    assert body["actions"][0]["action_id"] == needle_id


def test_list_actions_pagination_limit_and_offset(client):
    ids_in_creation_order = [
        _triggered_action(client, entity=f"b02-page-{i}", risk_tier="medium", signals=["ml_anomaly"])
        for i in range(5)
    ]
    # Most-recent-first - creation order reversed.
    expected_newest_first = list(reversed(ids_in_creation_order))

    page1 = client.get("/api/actions?limit=2&offset=0").get_json()
    assert page1["total"] == 5
    assert [a["action_id"] for a in page1["actions"]] == expected_newest_first[0:2]

    page2 = client.get("/api/actions?limit=2&offset=2").get_json()
    assert [a["action_id"] for a in page2["actions"]] == expected_newest_first[2:4]

    page3 = client.get("/api/actions?limit=2&offset=4").get_json()
    assert [a["action_id"] for a in page3["actions"]] == expected_newest_first[4:5]


def test_list_actions_default_limit_is_20(client):
    """Matches the Figma design's own literal example ("Showing 1-20 of
    80") - not an arbitrary round number."""
    for i in range(25):
        _triggered_action(client, entity=f"b02-default-limit-{i}", risk_tier="medium", signals=["ml_anomaly"])

    body = client.get("/api/actions").get_json()

    assert body["total"] == 25
    assert len(body["actions"]) == 20


def test_list_actions_limit_is_clamped(client):
    for i in range(3):
        _triggered_action(client, entity=f"b02-clamp-{i}", risk_tier="medium", signals=["ml_anomaly"])

    over_max = client.get("/api/actions?limit=10000").get_json()
    assert len(over_max["actions"]) == 3  # only 3 exist - clamp didn't force extra

    invalid = client.get("/api/actions?limit=not-a-number").get_json()
    assert len(invalid["actions"]) == 3  # falls back to the default (20), not a 400


def test_list_actions_combines_multiple_filters(client):
    match_id = _triggered_action(client, entity="b02-combo-match", risk_tier="medium", signals=["ml_anomaly"], host="airdr-target")
    _triggered_action(client, entity="b02-combo-wrong-host", risk_tier="medium", signals=["ml_anomaly"], host="airdr-other")
    _triggered_action(client, entity="b02-combo-wrong-tier", risk_tier="critical", signals=["ml_anomaly", "threat_intel"], host="airdr-target", indicator="1.2.3.4")

    body = client.get("/api/actions?risk_tier=medium&host=airdr-target").get_json()

    assert body["total"] == 1
    assert body["actions"][0]["action_id"] == match_id


# ---------------------------------------------------------------------------
# /api/detections host_id filter (task B0.2)
# ---------------------------------------------------------------------------


def test_list_detections_filters_by_host_id(tmp_path):
    from backend.detections import InMemoryDetectionStore

    store = InMemoryDetectionStore()
    store.add({"@timestamp": "2026-10-15T10:00:00+00:00", "host_id": "airdr-target", "anomaly_score": 0.2})
    store.add({"@timestamp": "2026-10-15T10:00:05+00:00", "host_id": "airdr-other", "anomaly_score": 0.9})

    app = create_app(
        controller=FakeHostController(),
        detection_store=store,
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.get("/api/detections?host_id=airdr-target", headers=_bearer_header(app))
        body = resp.get_json()

    assert len(body["detections"]) == 1
    assert body["detections"][0]["host_id"] == "airdr-target"


# ---------------------------------------------------------------------------
# /api/dashboard/summary (task B0.4)
# ---------------------------------------------------------------------------


def test_dashboard_summary_counts_are_accurate(client):
    # 2 critical triggers - one stays pending, one gets denied. Changed
    # 2026-10-29 (explicit user request): critical_alerts_count now only
    # counts the still-pending one - a resolved (denied/executed/undone)
    # critical no longer counts, matching active_alerts_count's own
    # real-time "needs attention right now" semantics for every tier.
    pending_critical = _triggered_action(client, entity="b04-c1", risk_tier="critical", signals=["ml_anomaly", "threat_intel"], indicator="1.2.3.4")
    denied_critical = _triggered_action(client, entity="b04-c2", risk_tier="critical", signals=["ml_anomaly", "threat_intel"], indicator="1.2.3.4")
    client.post(f"/api/actions/{denied_critical}/deny")

    # 1 medium trigger - auto-executes (PB-02), not pending, not critical.
    _triggered_action(client, entity="b04-m1", risk_tier="medium", signals=["ml_anomaly"])

    body = client.get("/api/dashboard/summary").get_json()

    # active_alerts_count: only the still-pending critical one (the medium
    # one auto-executed; the other critical one was denied).
    assert body["active_alerts_count"] == 1
    # critical_alerts_count: only the still-pending critical one - the
    # denied one has already been resolved, so it no longer counts.
    assert body["critical_alerts_count"] == 1
    assert pending_critical != denied_critical  # sanity: these really are two distinct actions


def test_dashboard_summary_critical_count_excludes_a_resolved_critical(client):
    critical_id = _triggered_action(client, entity="b04-c3", risk_tier="critical", signals=["ml_anomaly", "threat_intel"], indicator="1.2.3.4")
    assert client.get("/api/dashboard/summary").get_json()["critical_alerts_count"] == 1

    client.post(f"/api/actions/{critical_id}/approve")

    assert client.get("/api/dashboard/summary").get_json()["critical_alerts_count"] == 0


def test_dashboard_summary_critical_count_excludes_an_uncorroborated_honeyfile_trigger(client):
    # Task "wire-honeyfile-into-fusion" (2026-11-11): an uncorroborated
    # honey-file trigger (no detection_store wired into this app's ARM, so
    # never a PID-bearing signal to correlate against) is "high", not
    # "critical" - see arm.effective_risk_tier()'s own docstring. This KPI
    # must stay 0 for it, same as any other non-critical alert.
    client.post("/api/arm/trigger", json={"host": "airdr-target", "entity": "b04-h1", "signals": ["honeyfile"]})

    body = client.get("/api/dashboard/summary").get_json()
    assert body["critical_alerts_count"] == 0


def test_dashboard_summary_has_no_honeyfile_or_host_fields(client):
    """Deliberately absent, not null/0 - no real backend data source
    exists yet for either (see the route's own comment); fabricating a
    plausible-looking number would violate this project's "never
    fabricate data" discipline."""
    body = client.get("/api/dashboard/summary").get_json()

    assert set(body.keys()) == {"active_alerts_count", "critical_alerts_count"}


# ---------------------------------------------------------------------------
# /api/system/storage-health (SDD §9.3, real gap found during the
# capacity/load test, 2026-10-22 - planning/capacity-load-test-spec.md)
# ---------------------------------------------------------------------------


def test_storage_health_degrades_to_unknown_when_unconfigured(client):
    """The default `client` fixture sets no STORAGE_HEALTH_OPENSEARCH_*
    env vars - this must be a clean status="unknown" response, not a 503
    or a fabricated percentage."""
    body = client.get("/api/system/storage-health").get_json()

    assert body["status"] == "unknown"
    assert body["used_bytes"] is None
    assert body["target_bytes"] == 50 * 1024**3


def test_storage_health_route_returns_a_real_injected_readers_result():
    """Full plumbing check - a real StorageHealthReader passed into
    create_app() must be the one this route actually calls, not silently
    ignored in favor of the default."""
    from backend.storage_health import StorageHealthReader

    class FakeStorageHealthReader(StorageHealthReader):
        def get_storage_health(self):
            return {"used_bytes": 123, "target_bytes": 456, "percent_used": 0.27, "status": "ok"}

    app = create_app(
        controller=FakeHostController(),
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        storage_health_reader=FakeStorageHealthReader(),
    )
    app.config["TESTING"] = True
    with app.test_client() as c:
        headers = _bearer_header(app)
        body = c.get("/api/system/storage-health", headers=headers).get_json()

    assert body == {"used_bytes": 123, "target_bytes": 456, "percent_used": 0.27, "status": "ok"}


def test_storage_health_requires_auth():
    app = create_app(controller=FakeHostController(), jwt_secret_key=TEST_JWT_SECRET_KEY)
    app.config["TESTING"] = True
    with app.test_client() as c:
        assert c.get("/api/system/storage-health").status_code == 401


# ---------------------------------------------------------------------------
# /api/system/hosts - the Hosts screen's real backend support
# (backend/host_health.py). No credential gate (unlike storage/system
# health above), so the default LocalHostHealthReader is always live -
# these tests only check the route's own plumbing, real TCP-probe
# correctness is backend/tests/test_host_health.py's job.


def test_hosts_route_returns_a_real_injected_readers_result():
    """Full plumbing check - a real HostHealthReader passed into
    create_app() must be the one this route actually calls, not silently
    ignored in favor of the default LocalHostHealthReader."""
    from backend.host_health import HostHealthReader

    class FakeHostHealthReader(HostHealthReader):
        def get_host_health(self):
            return [{"id": "airdr-target", "status": "unreachable"}]

    app = create_app(
        controller=FakeHostController(),
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        host_health_reader=FakeHostHealthReader(),
    )
    app.config["TESTING"] = True
    with app.test_client() as c:
        headers = _bearer_header(app)
        body = c.get("/api/system/hosts", headers=headers).get_json()

    assert body == {"hosts": [{"id": "airdr-target", "status": "unreachable"}]}


def test_hosts_requires_auth():
    app = create_app(controller=FakeHostController(), jwt_secret_key=TEST_JWT_SECRET_KEY)
    app.config["TESTING"] = True
    with app.test_client() as c:
        assert c.get("/api/system/hosts").status_code == 401


# ---------------------------------------------------------------------------
# /api/alerts/<id>/explanation (task B1.5, planning/shap-explainability-
# spec.md) - real SHAP attribution over the real RF+XGBoost ensemble.
# backend/tests/test_shap_explain.py already covers the correctness
# identity (efficiency property) against the real models directly; these
# tests only check this route's own plumbing (404/available-false/auth).
# ---------------------------------------------------------------------------

_ML_DETECTION = {
    "model_version": "v4",
    "anomaly_score": 0.78,
    "n_events": 340,
    "file_mod_rate": 12.5,
    "write_read_ratio": 4.1,
    "rename_rate": 0.62,
    "unique_extensions_touched": 5,
    "event_mask": 7,
    "entropy_score": 0.87,
    "encryption_rate": 0.9,
}


def test_explanation_unknown_action_id_is_404(client):
    assert client.get("/api/alerts/does-not-exist/explanation").status_code == 404


def test_explanation_requires_auth():
    app = create_app(controller=FakeHostController(), jwt_secret_key=TEST_JWT_SECRET_KEY)
    app.config["TESTING"] = True
    with app.test_client() as c:
        assert c.get("/api/alerts/some-id/explanation").status_code == 401


def test_explanation_available_false_for_a_trigger_with_no_ml_detection(client):
    trigger_resp = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-shap1", "risk_tier": "critical", "process_id": 1},
    )
    action_id = trigger_resp.get_json()["action_id"]

    body = client.get(f"/api/alerts/{action_id}/explanation").get_json()
    assert body == {"action_id": action_id, "available": False}


def test_explanation_available_true_for_an_ml_sourced_trigger(client):
    trigger_resp = client.post(
        "/api/arm/trigger",
        json={
            "host": "airdr-target",
            "entity": "app-shap2",
            "risk_tier": "critical",
            "process_id": 2,
            "signals": ["ml_anomaly"],
            "ml_detection": _ML_DETECTION,
        },
    )
    action_id = trigger_resp.get_json()["action_id"]

    body = client.get(f"/api/alerts/{action_id}/explanation").get_json()
    assert body["action_id"] == action_id
    assert body["available"] is True
    assert body["model"] == "rf_xgb_ensemble_v5"
    assert len(body["contributions"]) == 10  # v5: 8 original + new_extension_rate/distinct_paths_touched
    assert isinstance(body["explanation_line"], str) and body["explanation_line"]


# ---------------------------------------------------------------------------
# /api/events/stream (task B0.3) - the real generator the route returns,
# exercised directly (not through the WSGI test client's own response-
# buffering, which would eagerly try to fully consume this intentionally
# infinite generator and hang the test). Calling the view function
# directly inside a real request context still exercises the real
# @require_auth() gating and the real Response(..., mimetype=...) object -
# only the "drain a streaming HTTP body through werkzeug's test client"
# part is bypassed, since that part isn't this route's own logic to test.
# ---------------------------------------------------------------------------


def _app_with_event_bus(tmp_path):
    from backend.events import EventBus

    bus = EventBus()
    app = create_app(
        controller=FakeHostController(),
        event_bus=bus,
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    return app, bus


def test_events_stream_response_has_the_right_content_type(tmp_path):
    app, _bus = _app_with_event_bus(tmp_path)
    with app.test_request_context("/api/events/stream", headers=_bearer_header(app)):
        resp = app.view_functions["events_stream"]()
        try:
            assert resp.mimetype == "text/event-stream"
            assert resp.headers["X-Accel-Buffering"] == "no"
        finally:
            resp.response.close()


def test_events_stream_yields_a_real_frame_matching_the_wire_contract(tmp_path):
    """The exact shape the frontend's consuming hook is built against:
    "data: <json>\\n\\n", no "event:" line, {"type", "action_id"} inside
    the JSON body."""
    import json
    import threading

    app, bus = _app_with_event_bus(tmp_path)

    received = {}

    def read_one_frame():
        with app.test_request_context("/api/events/stream", headers=_bearer_header(app)):
            resp = app.view_functions["events_stream"]()
            received["frame"] = next(resp.response)
            resp.response.close()

    t = threading.Thread(target=read_one_frame)
    t.start()

    # Wait for the generator to actually reach bus.subscribe() before
    # publishing - a publish before any subscriber exists is correctly
    # dropped (EventBus's own documented "no replay" contract), which
    # would make this test flaky, not the behavior under test.
    for _ in range(100):
        if bus._subscribers:
            break
        threading.Event().wait(0.01)
    assert bus._subscribers, "generator never reached subscribe() in time"

    bus.publish({"type": "action_created", "action_id": "evt-test-1"})
    t.join(timeout=2)

    assert received["frame"] == 'data: ' + json.dumps({"type": "action_created", "action_id": "evt-test-1"}) + '\n\n'


def test_events_stream_unsubscribes_on_client_disconnect(tmp_path):
    """Closing the generator (what happens when a real client disconnects
    mid-stream) must remove its queue from the bus - otherwise this bus
    leaks one queue per connection forever (EventBus's own docstring).

    generate()'s loop body does blocking I/O (q.get(timeout=...)), not a
    bare yield - a generator can only be safely .close()'d once it's
    actually suspended AT a yield, never while another thread is still
    inside a blocking call within it. So this test: (1) starts a thread
    that calls next(gen), (2) waits for subscribe() to run, (3) publishes
    an event so q.get() returns and the generator reaches its yield
    (suspending there, with the thread's next() call now returned), (4)
    joins that thread, THEN (5) safely closes the now-suspended generator
    from the main thread."""
    import threading

    app, bus = _app_with_event_bus(tmp_path)

    with app.test_request_context("/api/events/stream", headers=_bearer_header(app)):
        resp = app.view_functions["events_stream"]()
        gen = resp.response

        def advance_to_first_yield():
            next(gen)

        t = threading.Thread(target=advance_to_first_yield)
        t.start()

        for _ in range(100):
            if bus._subscribers:
                break
            threading.Event().wait(0.01)
        assert bus._subscribers, "generator never reached subscribe() in time"

        bus.publish({"type": "action_created", "action_id": "evt-test-2"})
        t.join(timeout=2)
        assert len(bus._subscribers) == 1

        gen.close()  # simulates the client disconnecting - generator is safely suspended now

    assert len(bus._subscribers) == 0


# ---------------------------------------------------------------------------
# CORS (task "dashboard serving + CI/CD", 2026-10-15) - the dashboard
# (airdr-detect:3000) is a different origin from this API
# (airdr-detect:5000) per the browser's same-origin policy; without
# these headers every fetch() call from the real frontend would be
# silently blocked with no backend-visible error at all.
# ---------------------------------------------------------------------------


def test_cors_headers_added_for_an_allowed_origin(client):
    resp = client.get("/api/actions", headers={"Origin": "http://10.20.0.63:3000"})
    assert resp.headers.get("Access-Control-Allow-Origin") == "http://10.20.0.63:3000"
    assert resp.headers.get("Vary") == "Origin"


def test_cors_headers_omitted_for_a_disallowed_origin(client):
    resp = client.get("/api/actions", headers={"Origin": "http://evil.example"})
    assert "Access-Control-Allow-Origin" not in resp.headers


def test_cors_headers_omitted_when_no_origin_header_at_all(client):
    """Service-to-service callers (Wazuh active-response scripts, this
    project's own deploy script's health check) never send a browser-set
    Origin header - confirms these headers are simply never added for
    them, not that they're somehow harmful."""
    resp = client.get("/health")
    assert "Access-Control-Allow-Origin" not in resp.headers


def test_cors_preflight_options_request_succeeds_with_no_auth_token(tmp_path):
    """Flask auto-answers OPTIONS at the routing layer, before
    @require_auth() or any view function ever runs (confirmed directly
    against the installed Flask source - a browser's real CORS
    preflight never sends the Authorization header it's asking
    permission to send, so if this route required auth for OPTIONS too,
    every cross-origin authenticated request would be unconditionally
    blocked)."""
    app = create_app(
        controller=FakeHostController(),
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.options("/api/actions", headers={"Origin": "http://10.20.0.63:3000"})

    assert resp.status_code == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == "http://10.20.0.63:3000"
    assert resp.headers.get("Access-Control-Allow-Headers") == "Authorization, Content-Type"


def test_default_cors_allowed_origins_is_the_real_dashboard_address(monkeypatch):
    from backend.app import _cors_allowed_origins

    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)
    assert _cors_allowed_origins() == ["http://10.20.0.63:3000"]


def test_cors_allowed_origins_env_var_supports_multiple_comma_separated(monkeypatch):
    from backend.app import _cors_allowed_origins

    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "http://a.example, http://b.example")
    assert _cors_allowed_origins() == ["http://a.example", "http://b.example"]


def test_cors_allowed_methods_covers_every_real_route_method(client):
    """Real incident (2026-10-29): adding PUT/DELETE /api/honeyfiles
    without also widening Access-Control-Allow-Methods meant a cross-
    origin PUT/DELETE's preflight OPTIONS response still only listed
    GET/POST/OPTIONS - the browser blocked the real request before it
    ever reached this backend (no JSON body, so apiClient.ts's
    ApiRequestError never fires - the dashboard just showed a generic
    "Could not update/delete..." with no real error to show). Derives
    the real method set from the app's own url_map rather than hardcoding
    a list a second time, so adding any future PATCH/etc. route without
    widening this header fails this test immediately instead of only
    failing live, cross-origin, in a browser - the one environment none
    of this suite's Flask-test-client or mocked-network e2e tests ever
    exercises."""
    exempt = {"HEAD", "OPTIONS"}
    real_methods = set()
    for rule in client.application.url_map.iter_rules():
        real_methods |= rule.methods - exempt

    resp = client.options("/api/actions", headers={"Origin": "http://10.20.0.63:3000"})
    allowed = {m.strip() for m in resp.headers["Access-Control-Allow-Methods"].split(",")}

    assert real_methods <= allowed


# ---------------------------------------------------------------------------
# POST /api/honeyfiles (task "remote honeyfile creation", 2026-10-29)
# ---------------------------------------------------------------------------


def _admin_header(app):
    return _bearer_header(app, role="administrator")


def test_create_honeyfile_requires_administrator_role(client):
    """`client`'s default token is role=analyst (see the fixture above) -
    SDD S9.2 reserves configuration actions for the administrator role."""
    resp = client.post("/api/honeyfiles", json={"path": "/srv/finance/new_decoy.xlsx"})
    assert resp.status_code == 403


def test_create_honeyfile_success_is_visible_on_the_next_list_call(client):
    resp = client.post(
        "/api/honeyfiles",
        json={"path": "/srv/finance/new_decoy.xlsx"},
        headers=_admin_header(client.application),
    )
    body = resp.get_json()
    assert resp.status_code == 201
    assert body["path"] == "/srv/finance/new_decoy.xlsx"
    assert body["present"] is True
    assert body["deployed_at"]  # a real timestamp, not fabricated/omitted

    # Really went over the (fake) SSH channel, not just recorded locally.
    call_name, call_args = client.fake_controller.calls[-1]
    assert call_name == "create_honeyfile"
    assert call_args[0] == "airdr-target"
    assert call_args[1] == "/srv/finance/new_decoy.xlsx"

    listing = client.get("/api/honeyfiles").get_json()["honeyfiles"]
    assert any(h["path"] == "/srv/finance/new_decoy.xlsx" and h["deployed_at"] == body["deployed_at"] for h in listing)


def test_create_honeyfile_rejects_a_path_outside_the_watched_directories(client):
    resp = client.post(
        "/api/honeyfiles",
        json={"path": "/etc/passwd"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 400
    assert client.fake_controller.calls == []  # never even attempted remotely


def test_create_honeyfile_rejects_path_traversal(client):
    resp = client.post(
        "/api/honeyfiles",
        json={"path": "/srv/finance/../../etc/passwd"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 400
    assert client.fake_controller.calls == []


def test_create_honeyfile_rejects_a_path_that_already_exists(client):
    resp = client.post(
        "/api/honeyfiles",
        # One of the 7 real Ansible-declared decoys (honeyfiles.
        # KNOWN_HONEYFILE_PATHS) - must be rejected without ever touching
        # the (fake) SSH channel.
        json={"path": "/srv/finance/Q3_2026_Payroll_Master.xlsx"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 409
    assert client.fake_controller.calls == []


def test_create_honeyfile_reports_a_remote_failure_without_persisting_it(client):
    client.fake_controller.fail_on.add("create_honeyfile")

    resp = client.post(
        "/api/honeyfiles",
        json={"path": "/srv/records/new_decoy.pdf"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 502

    listing = client.get("/api/honeyfiles").get_json()["honeyfiles"]
    assert not any(h["path"] == "/srv/records/new_decoy.pdf" for h in listing)


def test_create_honeyfile_marks_the_new_entry_source_custom(client):
    client.post(
        "/api/honeyfiles",
        json={"path": "/srv/finance/new_decoy.xlsx"},
        headers=_admin_header(client.application),
    )
    listing = client.get("/api/honeyfiles").get_json()["honeyfiles"]
    entry = next(h for h in listing if h["path"] == "/srv/finance/new_decoy.xlsx")
    assert entry["source"] == "custom"

    static_entry = next(h for h in listing if h["path"] == "/srv/finance/Q3_2026_Payroll_Master.xlsx")
    assert static_entry["source"] == "static"


# ---------------------------------------------------------------------------
# PUT /api/honeyfiles (task "remote honeyfile creation", extended with
# update/delete, 2026-10-29)
# ---------------------------------------------------------------------------


def test_update_honeyfile_requires_administrator_role(client):
    resp = client.put(
        "/api/honeyfiles",
        json={"path": "/srv/finance/Q3_2026_Payroll_Master.xlsx", "content": "new content"},
    )
    assert resp.status_code == 403


def test_update_honeyfile_overwrites_content_on_a_static_decoy(client):
    resp = client.put(
        "/api/honeyfiles",
        json={"path": "/srv/finance/Q3_2026_Payroll_Master.xlsx", "content": "updated content\n"},
        headers=_admin_header(client.application),
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["path"] == "/srv/finance/Q3_2026_Payroll_Master.xlsx"
    assert body["source"] == "static"

    call_name, call_args = client.fake_controller.calls[-1]
    assert call_name == "create_honeyfile"
    assert call_args[1] == "/srv/finance/Q3_2026_Payroll_Master.xlsx"
    assert call_args[2] == "updated content\n"


def test_update_honeyfile_rejects_an_unknown_path(client):
    resp = client.put(
        "/api/honeyfiles",
        json={"path": "/srv/finance/does_not_exist.xlsx", "content": "x"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 404
    assert client.fake_controller.calls == []


def test_update_honeyfile_reports_a_remote_failure(client):
    client.fake_controller.fail_on.add("create_honeyfile")

    resp = client.put(
        "/api/honeyfiles",
        json={"path": "/srv/finance/Q3_2026_Payroll_Master.xlsx", "content": "x"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 502


# ---------------------------------------------------------------------------
# DELETE /api/honeyfiles (task "remote honeyfile creation", extended with
# update/delete, 2026-10-29)
# ---------------------------------------------------------------------------


def test_delete_honeyfile_requires_administrator_role(client):
    client.post(
        "/api/honeyfiles",
        json={"path": "/srv/finance/new_decoy.xlsx"},
        headers=_admin_header(client.application),
    )
    resp = client.delete("/api/honeyfiles", json={"path": "/srv/finance/new_decoy.xlsx"})
    assert resp.status_code == 403


def test_delete_honeyfile_removes_a_custom_decoy(client):
    client.post(
        "/api/honeyfiles",
        json={"path": "/srv/finance/new_decoy.xlsx"},
        headers=_admin_header(client.application),
    )

    resp = client.delete(
        "/api/honeyfiles",
        json={"path": "/srv/finance/new_decoy.xlsx"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 200
    assert resp.get_json() == {"path": "/srv/finance/new_decoy.xlsx", "deleted": True}

    call_name, call_args = client.fake_controller.calls[-1]
    assert call_name == "delete_honeyfile"
    assert call_args == ("airdr-target", "/srv/finance/new_decoy.xlsx")

    listing = client.get("/api/honeyfiles").get_json()["honeyfiles"]
    assert not any(h["path"] == "/srv/finance/new_decoy.xlsx" for h in listing)


def test_delete_honeyfile_rejects_a_static_decoy(client):
    resp = client.delete(
        "/api/honeyfiles",
        json={"path": "/srv/finance/Q3_2026_Payroll_Master.xlsx"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 400
    assert client.fake_controller.calls == []

    # Still reported as present - nothing was actually touched.
    listing = client.get("/api/honeyfiles").get_json()["honeyfiles"]
    assert any(h["path"] == "/srv/finance/Q3_2026_Payroll_Master.xlsx" for h in listing)


def test_delete_honeyfile_rejects_an_unknown_path(client):
    resp = client.delete(
        "/api/honeyfiles",
        json={"path": "/srv/finance/does_not_exist.xlsx"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 404
    assert client.fake_controller.calls == []


def test_delete_honeyfile_reports_a_remote_failure_without_removing_the_registry_entry(client):
    client.post(
        "/api/honeyfiles",
        json={"path": "/srv/finance/new_decoy.xlsx"},
        headers=_admin_header(client.application),
    )
    client.fake_controller.fail_on.add("delete_honeyfile")

    resp = client.delete(
        "/api/honeyfiles",
        json={"path": "/srv/finance/new_decoy.xlsx"},
        headers=_admin_header(client.application),
    )
    assert resp.status_code == 502

    listing = client.get("/api/honeyfiles").get_json()["honeyfiles"]
    assert any(h["path"] == "/srv/finance/new_decoy.xlsx" for h in listing)


# ---------------------------------------------------------------------------
# System Control Panel - GET /api/admin/* (task-breakdown.md S5.7). Every
# route is administrator-only and read-only - see app.py's own section
# docstring for why this doesn't build live CRUD for the allow-list, safety
# config, or user roster.
# ---------------------------------------------------------------------------


def test_admin_allow_list_requires_administrator_role(client):
    resp = client.get("/api/admin/allow-list")
    assert resp.status_code == 403


def test_admin_allow_list_returns_the_in_memory_allow_list_not_a_fresh_file_read(client, tmp_path):
    # ARM loads the allow-list once at construction (same "provisioned,
    # not live-edited" model this whole feature deliberately respects).
    # This client's app was already built (fixture-time) against an
    # empty allow_list_path - writing real content to that same path
    # AFTER construction and confirming the route still reports the
    # original empty default proves this route reads ARM's own
    # in-memory copy, not a fresh file read that would see this write.
    (tmp_path / "critical_assets.yml").write_text('hosts:\n  - "airdr-siem"\n  - "*-prod"\n')

    resp = client.get("/api/admin/allow-list", headers=_admin_header(client.application))
    assert resp.status_code == 200
    assert resp.get_json() == {"hosts": []}


def test_admin_allow_list_reflects_a_real_configured_allow_list(tmp_path):
    (tmp_path / "critical_assets.yml").write_text('hosts:\n  - "airdr-siem"\n  - "*-prod"\n')
    app = create_app(
        controller=FakeHostController(),
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.get("/api/admin/allow-list", headers=_admin_header(app))
        assert resp.status_code == 200
        assert resp.get_json() == {"hosts": ["airdr-siem", "*-prod"]}


def test_admin_config_requires_administrator_role(client):
    resp = client.get("/api/admin/config")
    assert resp.status_code == 403


def test_admin_config_returns_real_safety_constants(client):
    from backend.risk_fusion import DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS, DEFAULT_THRESHOLD

    resp = client.get("/api/admin/config", headers=_admin_header(client.application))
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ml_anomaly_threshold"] == DEFAULT_THRESHOLD
    # This client's app was built with no allow_single_signal_containment
    # override - ARM's own real default (False) must come through
    # unchanged, matching the team's 2026-11-11 decision to leave it off.
    assert body["allow_single_signal_containment"] is False
    assert body["honeyfile_correlation_window_seconds"] == DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS


def test_admin_users_requires_administrator_role(client):
    resp = client.get("/api/admin/users")
    assert resp.status_code == 403


def test_admin_users_returns_usernames_and_roles_never_password_hash(tmp_path):
    from backend.auth import InMemoryUserStore, User, hash_password

    user_store = InMemoryUserStore()
    user_store.add(User(username="alice", password_hash=hash_password("pw1"), role="analyst"))
    user_store.add(User(username="bob", password_hash=hash_password("pw2"), role="administrator"))
    app = create_app(
        controller=FakeHostController(),
        user_store=user_store,
        jwt_secret_key=TEST_JWT_SECRET_KEY,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    with app.test_client() as c:
        resp = c.get("/api/admin/users", headers=_admin_header(app))
        assert resp.status_code == 200
        body = resp.get_json()
        users = {u["username"]: u["role"] for u in body["users"]}
        assert users == {"alice": "analyst", "bob": "administrator"}
        assert "password_hash" not in json.dumps(body)


def test_list_actions_includes_related_containment_for_each_alert(client, monkeypatch):
    # Dashboard link (2026-12-04): the list response carries, per alert, the
    # containment record that acted on its process, even when that record is
    # filtered out of the page (status=pending_approval here).
    monkeypatch.setenv("LOCAL_FAST_FREEZE_ENABLED", "1")
    resp = client.post(
        "/api/arm/fast_freeze",
        json={"host": "airdr-target", "entity": "airdr-target:4011", "process_id": 4011,
              "trigger_timestamp": "trip-t0", "local_freeze_verified": True, "trigger_reason": "ransom_note_spray"},
    )
    assert resp.status_code == 200, resp.get_json()
    trig = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "airdr-target:4011", "risk_tier": "critical", "process_id": 4011,
              "signals": ["ml_anomaly", "threat_intel"], "source": "faust_stream"},
    )
    assert trig.status_code == 200, trig.get_json()

    body = client.get("/api/actions?status=pending_approval").get_json()
    alert = next(a for a in body["actions"] if a["playbook_id"] == "PB-01")
    assert [c["state"] for c in alert["related_containment"]] == ["terminated"]
    assert alert["related_containment"][0]["playbook_id"] == "PB-FAST-FREEZE"


def test_threat_intel_matches_endpoint_lists_ti_alerts_with_links(client):
    sha = "4dc06ecee904b9165fa699b026045c1b6408cc7061df3d2a7bc2b7b4f0879f4d"
    resp = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "airdr-target:4011", "risk_tier": "critical", "process_id": 4011,
              "signals": ["ml_anomaly", "threat_intel"], "indicator": sha, "detection_id": "det-1",
              "threat_intel": {"indicator": sha, "indicator_type": "hash", "source": "m4", "verdict": "malicious",
                               "sources": ["abusech"], "providers": [{"provider": "abusech", "status": "hit"}]}},
    )
    assert resp.status_code == 200
    _triggered_action(client, entity="other", risk_tier="medium", signals=["ml_anomaly"])

    body = client.get("/api/threat-intel/matches").get_json()
    assert body["total"] == 1
    row = body["matches"][0]
    assert row["alert_id"] == resp.get_json()["action_id"]
    assert row["detection_id"] == "det-1" and row["indicator"] == sha
    assert row["details_recorded"] is True and row["verdict"] == "malicious"
    assert any("bazaar.abuse.ch/sample/" in l["url"] for l in row["links"])


def test_system_health_lists_live_components_and_retired_ones(tmp_path):
    from backend.pipeline_health import PipelineHealthReader

    reader = PipelineHealthReader(
        latest_detection=lambda: None, list_actions=lambda: [], m4_url=None, kafka_host=None,
    )
    app = create_app(
        controller=FakeHostController(), jwt_secret_key=TEST_JWT_SECRET_KEY,
        audit_log_path=tmp_path / "audit.jsonl", allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
        honeyfile_registry_path=tmp_path / "custom_honeyfiles.json", pipeline_health_reader=reader,
    )
    body = app.test_client().get("/api/system/health", headers=_bearer_header(app)).get_json()
    assert {c["id"] for c in body["components"]} == {"detection_pipeline", "kafka", "m4_threat_intel", "fast_local_watcher"}
    assert any("Wazuh" in r["name"] for r in body["retired"])
    assert "opensearch" in body  # old keys kept


def test_decisions_record_the_signed_in_user(client, tmp_path):
    """Approve, deny and undo record who decided: the JWT `sub` of the
    caller ("test-user" from _bearer_header), on the action record and in
    the audit trail."""
    approved = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-who-1", "risk_tier": "critical"},
    ).get_json()["action_id"]
    denied = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-who-2", "risk_tier": "high", "indicator": "1.2.3.4"},
    ).get_json()["action_id"]

    client.post(f"/api/actions/{approved}/approve")
    client.post(f"/api/actions/{approved}/undo")
    client.post(f"/api/actions/{denied}/deny", json={"denial_reason": "false_positive"})

    records = {a["action_id"]: a for a in client.get("/api/actions").get_json()["actions"]}
    assert records[approved]["approved_by"] == "test-user"
    assert records[approved]["undone_by"] == "test-user"
    assert records[denied]["denied_by"] == "test-user"

    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    actors = {(e["event"], e["action_id"]): e.get("actor") for e in events if "action_id" in e}
    assert actors[("action_approved", approved)] == "test-user"
    assert actors[("action_undone", approved)] == "test-user"
    assert actors[("action_denied", denied)] == "test-user"
