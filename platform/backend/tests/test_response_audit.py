"""
ResponseAuditWriter / OpenSearchResponseAuditWriter / AuditLog dual-write
tests (task 4.1 Phase B, closing the "ai-rdr-response-audit-* has a mapping
but nothing writes to it" gap AuditLog's own docstring disclosed since this
module was first written).

No live OpenSearch access - every `requests` call is mocked, same precedent
as backend/tests/test_action_store.py.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests

from backend.arm import (
    AuditLog,
    OpenSearchResponseAuditWriter,
    _event_to_response_audit_doc,
    _rollback_status_from_undo_results,
)


# ---------------------------------------------------------------------------
# _event_to_response_audit_doc() - the translation from AuditLog's own
# free-form event dicts to the SDD's named ai-rdr-response-audit-* schema.
# ---------------------------------------------------------------------------


def test_translates_trigger_logged_only_target_entity_from_nested_trigger():
    doc = _event_to_response_audit_doc(
        {"event": "trigger_logged_only", "trigger": {"host": "airdr-target", "entity": "app-e1"}}
    )
    assert doc["action_type"] == "trigger_logged_only"
    assert doc["action_status"] == "logged_only"
    assert doc["target_entity"] == "app-e1"
    assert doc["action_id"] is None
    assert doc["playbook_id"] is None
    assert doc["executed_by"] == "system"
    assert doc["rollback_status"] is None


def test_translates_trigger_deduped_with_enriched_fields():
    doc = _event_to_response_audit_doc(
        {
            "event": "trigger_deduped",
            "action_id": "abc123",
            "playbook_id": "PB-02",
            "entity": "app-e2",
            "host": "airdr-target",
        }
    )
    assert doc["action_type"] == "trigger_deduped"
    assert doc["action_status"] == "deduped"
    assert doc["action_id"] == "abc123"
    assert doc["playbook_id"] == "PB-02"
    assert doc["target_entity"] == "app-e2"  # entity wins over host


def test_translates_playbook_executed():
    doc = _event_to_response_audit_doc(
        {
            "event": "playbook_executed",
            "action_id": "abc123",
            "results": [{"action": "snapshot_target", "status": "success"}],
            "playbook_id": "PB-02",
            "entity": "app-e3",
            "host": "airdr-target",
        }
    )
    assert doc["action_type"] == "playbook_executed"
    assert doc["action_status"] == "executed"
    assert doc["target_entity"] == "app-e3"


def test_translates_action_approved_and_action_denied():
    approved = _event_to_response_audit_doc(
        {"event": "action_approved", "action_id": "a1", "playbook_id": "PB-01", "entity": "e", "host": "h"}
    )
    denied = _event_to_response_audit_doc(
        {"event": "action_denied", "action_id": "a2", "playbook_id": "PB-03", "entity": "e", "host": "h"}
    )
    assert approved["action_status"] == "approved"
    assert denied["action_status"] == "denied"


def test_unknown_event_type_falls_back_to_the_literal_string():
    doc = _event_to_response_audit_doc({"event": "some_future_event_type", "action_id": "x"})
    assert doc["action_type"] == "some_future_event_type"
    assert doc["action_status"] == "some_future_event_type"


def test_target_entity_falls_back_through_entity_host_then_nested_trigger():
    # entity wins over host
    assert _event_to_response_audit_doc({"event": "e", "entity": "E", "host": "H"})["target_entity"] == "E"
    # host used when entity absent
    assert _event_to_response_audit_doc({"event": "e", "host": "H"})["target_entity"] == "H"
    # nested trigger.entity used when neither top-level key is present
    assert (
        _event_to_response_audit_doc({"event": "e", "trigger": {"entity": "TE"}})["target_entity"] == "TE"
    )
    # nothing available anywhere -> None, not a crash
    assert _event_to_response_audit_doc({"event": "e"})["target_entity"] is None


# ---------------------------------------------------------------------------
# _rollback_status_from_undo_results() - collapses undo()'s own per-step
# results into one rollback_status value.
# ---------------------------------------------------------------------------


def test_rollback_status_none_when_no_undo_results():
    assert _rollback_status_from_undo_results(None) is None
    assert _rollback_status_from_undo_results([]) is None


def test_rollback_status_reversed_when_every_step_reversed_or_not_reversible():
    results = [{"status": "reversed"}, {"status": "not_reversible"}]
    assert _rollback_status_from_undo_results(results) == "reversed"


def test_rollback_status_failed_only_when_every_step_failed():
    assert _rollback_status_from_undo_results([{"status": "failed"}, {"status": "failed"}]) == "failed"


def test_rollback_status_partial_on_mixed_results():
    results = [{"status": "reversed"}, {"status": "failed"}]
    assert _rollback_status_from_undo_results(results) == "partial"


def test_action_undone_doc_carries_its_rollback_status():
    doc = _event_to_response_audit_doc(
        {"event": "action_undone", "action_id": "a1", "undo_results": [{"status": "reversed"}]}
    )
    assert doc["rollback_status"] == "reversed"


# ---------------------------------------------------------------------------
# OpenSearchResponseAuditWriter - never-raise, date-rotating index naming
# (mirrors backend/irdp/writer.py's OpenSearchEventWriter, the correct
# precedent for an append-only writer - not the keyed stores' single
# concrete index).
# ---------------------------------------------------------------------------


@pytest.fixture
def writer() -> OpenSearchResponseAuditWriter:
    return OpenSearchResponseAuditWriter(host="airdr-siem.example", username="u", password="p")


def _fake_response(status_code=200):
    resp = MagicMock()
    resp.status_code = status_code
    return resp


def test_write_posts_to_a_daily_rotating_index(writer):
    # Real perf fix (backend-wide latency audit, 2026-10-15): one long-
    # lived `requests.Session` (connection reuse) instead of bare
    # `requests.post()` - patch the Session class method; auth is set
    # once on the session in __init__, checked separately below.
    assert writer._session.auth == ("u", "p")
    with patch("requests.Session.post", return_value=_fake_response()) as mock_post:
        writer.write({"action_id": "a1", "action_type": "playbook_executed"})

    mock_post.assert_called_once()
    url = mock_post.call_args[0][0]
    assert "/ai-rdr-response-audit-" in url
    assert url.endswith("/_doc")
    kwargs = mock_post.call_args[1]
    assert kwargs["json"] == {"action_id": "a1", "action_type": "playbook_executed"}


def test_write_never_raises_on_timeout(writer):
    with patch("requests.Session.post", side_effect=requests.exceptions.Timeout):
        writer.write({"action_id": "a1"})  # must not raise


def test_write_never_raises_on_connection_error(writer):
    with patch("requests.Session.post", side_effect=requests.exceptions.ConnectionError):
        writer.write({"action_id": "a1"})  # must not raise


def test_write_never_raises_on_non_2xx_response(writer):
    with patch("requests.Session.post", return_value=_fake_response(500)):
        writer.write({"action_id": "a1"})  # must not raise, no raise_for_status() call either


# ---------------------------------------------------------------------------
# AuditLog dual-write: local file always, real writer only when given.
# ---------------------------------------------------------------------------


def test_audit_log_without_writer_only_writes_local_file(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.write({"event": "trigger_logged_only"})
    assert (tmp_path / "audit.jsonl").exists()
    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    assert len(lines) == 1


def test_audit_log_with_writer_also_calls_the_real_writer(tmp_path):
    fake_writer = MagicMock()
    log = AuditLog(tmp_path / "audit.jsonl", response_audit_writer=fake_writer)
    log.write({"event": "action_approved", "action_id": "a1", "playbook_id": "PB-01", "entity": "e", "host": "h"})

    # local file still happens
    assert (tmp_path / "audit.jsonl").exists()

    # AND the real writer was called, with the translated doc - not the raw event
    fake_writer.write.assert_called_once()
    doc = fake_writer.write.call_args[0][0]
    assert doc["action_type"] == "action_approved"
    assert doc["action_status"] == "approved"
    assert doc["action_id"] == "a1"


def test_executed_by_is_the_deciding_user():
    doc = _event_to_response_audit_doc(
        {"event": "action_approved", "action_id": "a1", "playbook_id": "PB-04", "entity": "e", "actor": "alice"}
    )
    assert doc["executed_by"] == "alice"
    assert doc["action_status"] == "approved"


def test_executed_by_falls_back_to_system_without_an_actor():
    doc = _event_to_response_audit_doc({"event": "action_undone", "action_id": "a2", "entity": "e"})
    assert doc["executed_by"] == "system"
