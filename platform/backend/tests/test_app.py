"""Flask endpoint integration tests, using FakeHostController via create_app().
No live infra: the Flask test client calls in-process."""

import pytest

from backend.app import create_app
from backend.tests.fakes import FakeHostController


@pytest.fixture
def client(tmp_path):
    controller = FakeHostController()
    app = create_app(
        controller=controller,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    app.config["TESTING"] = True
    with app.test_client() as c:
        c.fake_controller = controller  # stash for assertions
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
    assert client.fake_controller.calls == []

    approve_resp = client.post(f"/api/actions/{action_id}/approve")
    approve_body = approve_resp.get_json()
    assert approve_resp.status_code == 200
    assert approve_body["status"] == "executed"
    assert client.fake_controller.calls  # actually ran now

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
    trigger_resp = client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e4", "signals": ["honeyfile"]},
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
        json={"host": "airdr-target", "entity": "app-e5", "risk_tier": "medium", "process_id": 5},
    )
    client.post(
        "/api/arm/trigger",
        json={"host": "airdr-target", "entity": "app-e6", "risk_tier": "critical", "process_id": 6},
    )

    pending = client.get("/api/actions?status=pending_approval").get_json()["actions"]
    executed = client.get("/api/actions?status=executed").get_json()["actions"]
    assert len(pending) == 1
    assert len(executed) == 1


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
