"""
Tests for RealWazuhEventSource._hit_to_raw_event() - specifically the auditd
syscall classification logic. This had zero test coverage before (a static,
pure function with no live-infra dependency, fully testable with synthetic
hits, but never exercised with real-shaped data) - exactly how the numeric-
syscall-ID bug (fixed 2026-10-15, found live during PathPredict's
pathpredict-deployment-spec.md Part 2 validation) went unnoticed: every real
Wazuh/auditd alert's `data.audit.syscall` is the raw numeric syscall ID
(confirmed against a real alert's full_log: "syscall=82" on arch=c000003e,
i.e. x86_64's rename), not a resolved name like "rename" - the classification
logic only ever matched a resolved name, so every real honeyfile-watched
event silently fell through to the broad "read" fallback regardless of its
real operation, capping file_mod_rate/encryption_rate at 0 for all live
traffic.
"""

from __future__ import annotations

from backend.irdp.event_source import RealWazuhEventSource


def _hit(rule_id: str, syscall: str, file_name: str, key: str = "airdr_honeyfile_access", pid: str = "197477") -> dict:
    """Builds a hit shaped like a real Wazuh/auditd alert for one of this
    project's own honeyfile audit watches - mirrors the exact fields a real
    captured alert carries (data.audit.syscall as a raw numeric string,
    data.audit.key as the watch's -k value, data.audit.file.name as the
    affected path)."""
    return {
        "_id": "evt-1",
        "_source": {
            "timestamp": "2026-10-15T00:00:00.000+0000",
            "agent": {"id": "001", "name": "airdr-target"},
            "rule": {"id": rule_id},
            "data": {
                "audit": {
                    "syscall": syscall,
                    "key": key,
                    "pid": pid,
                    "exe": "/usr/bin/python3",
                    "file": {"name": file_name},
                }
            },
        },
    }


def test_numeric_rename_syscall_classifies_as_file_modify_not_read():
    """The exact real-world case this bug was found against: rule 100103
    (honeyfile rename), data.audit.syscall="82" (x86_64 rename, numeric, not
    the string "rename"). Before the fix, this fell through to "read"."""
    raw = RealWazuhEventSource._hit_to_raw_event(
        _hit(rule_id="100103", syscall="82", file_name="/srv/finance/.airdr-mock-scratch/")
    )
    assert raw.auditd_syscall == "rename"
    assert raw.honey_file_triggered is True


def test_numeric_write_syscall_classifies_as_write_not_read():
    raw = RealWazuhEventSource._hit_to_raw_event(
        _hit(rule_id="100100", syscall="1", file_name="/srv/finance/.airdr-mock-scratch/document_0000.txt")
    )
    assert raw.auditd_syscall == "write"


def test_numeric_pwrite64_syscall_classifies_as_write():
    raw = RealWazuhEventSource._hit_to_raw_event(
        _hit(rule_id="100100", syscall="18", file_name="/srv/finance/Q3_2026_Payroll_Master.xlsx")
    )
    assert raw.auditd_syscall == "write"


def test_numeric_unlink_syscall_classifies_as_delete():
    raw = RealWazuhEventSource._hit_to_raw_event(
        _hit(rule_id="100100", syscall="87", file_name="/srv/finance/.airdr-mock-scratch/document_0000.txt")
    )
    assert raw.auditd_syscall == "delete"


def test_numeric_read_syscall_classifies_as_read():
    raw = RealWazuhEventSource._hit_to_raw_event(
        _hit(rule_id="100100", syscall="0", file_name="/srv/finance/Q3_2026_Payroll_Master.xlsx")
    )
    assert raw.auditd_syscall == "read"


def test_already_resolved_string_syscall_name_still_works():
    """Backward-compat guard: if some other source ever provides an
    already-resolved name directly (not a numeric ID), the lookup's fallback
    (`.get(raw_syscall, raw_syscall)`) must leave it unchanged rather than
    breaking."""
    raw = RealWazuhEventSource._hit_to_raw_event(
        _hit(rule_id="100103", syscall="rename", file_name="/srv/records/Client_Contracts_Signed.pdf")
    )
    assert raw.auditd_syscall == "rename"


def test_unmapped_numeric_syscall_falls_back_to_honeyfile_key_default_read():
    """A syscall number this project doesn't bother mapping (e.g. open, 2)
    still gets the same "read" default any unresolved honeyfile-key event
    gets - deliberately matches the pre-fix behavior for anything outside the
    small set of operations this project's own auditd rules/mock harness
    actually exercise (see _X86_64_SYSCALL_NUM_TO_NAME's own docstring)."""
    raw = RealWazuhEventSource._hit_to_raw_event(
        _hit(rule_id="100100", syscall="2", file_name="/srv/finance/Q3_2026_Payroll_Master.xlsx")
    )
    assert raw.auditd_syscall == "read"


def test_non_honeyfile_non_fs_hit_has_no_auditd_syscall():
    """A hit with no audit block at all (has_fs_detail=False) must never
    carry a fabricated auditd_syscall value."""
    hit = {
        "_id": "evt-2",
        "_source": {
            "timestamp": "2026-10-15T00:00:00.000+0000",
            "agent": {"id": "001", "name": "airdr-target"},
            "rule": {"id": "5501"},
            "data": {"dstuser": "root"},
        },
    }
    raw = RealWazuhEventSource._hit_to_raw_event(hit)
    assert raw.auditd_syscall is None
    assert raw.honey_file_triggered is False


# ---------------------------------------------------------------------------
# Native Wazuh syscheck/FIM-whodata alerts (task 4.1) - real gap found during
# the capacity/load test (2026-10-22, planning/capacity-load-test-spec.md):
# a syscheck alert's own attribution fields live under a completely
# separate top-level key (`syscheck.*`, never `data.audit`), so
# `has_fs_detail` was unconditionally False for every one of them before
# this fix - they reached raw_wazuh_logs/normalized_events but never became
# an fs_event and never fed ML scoring at all.
# ---------------------------------------------------------------------------


def _syscheck_hit(event: str, path: str, rule_id: str = "550") -> dict:
    """Shaped exactly like a real captured syscheck/whodata alert (verified
    live, 2026-10-21, task 4.1's own FIM whodata deployment) - process/user
    attribution under syscheck.audit.*, never data.audit.*."""
    return {
        "_id": "evt-syscheck-1",
        "_source": {
            "timestamp": "2026-10-22T00:00:00.000+0000",
            "agent": {"id": "001", "name": "airdr-target"},
            "rule": {"id": rule_id, "mitre": {"id": ["T1565.001"]}},
            "full_log": f"File '{path}' {event}",
            "syscheck": {
                "path": path,
                "mode": "whodata",
                "event": event,
                "audit": {
                    "user": {"id": "0", "name": "root"},
                    "process": {
                        "id": "327638",
                        "name": "/usr/bin/tee",
                        "parent_name": "/usr/bin/sudo",
                    },
                    "login_user": {"id": "1008", "name": "hermes"},
                    "effective_user": {"id": "0", "name": "root"},
                },
            },
        },
    }


def test_syscheck_modified_event_classifies_as_write_and_is_honey_file_triggered_false():
    raw = RealWazuhEventSource._hit_to_raw_event(
        _syscheck_hit(event="modified", path="/srv/app-config/airdr-detect.conf")
    )
    assert raw.auditd_syscall == "write"
    assert raw.honey_file_triggered is False
    assert raw.file_path == "/srv/app-config/airdr-detect.conf"


def test_syscheck_added_event_also_classifies_as_write():
    raw = RealWazuhEventSource._hit_to_raw_event(
        _syscheck_hit(event="added", path="/srv/app-config/new-file.conf")
    )
    assert raw.auditd_syscall == "write"


def test_syscheck_deleted_event_classifies_as_delete():
    raw = RealWazuhEventSource._hit_to_raw_event(
        _syscheck_hit(event="deleted", path="/srv/app-config/old-file.conf")
    )
    assert raw.auditd_syscall == "delete"


def test_syscheck_process_and_login_user_attribution_is_extracted():
    """process_id/process_name come from syscheck.audit.process, not
    data.audit (empty for a syscheck alert) - and user_id uses login_user
    (the real actor, matching auditd's own auid semantic), not user (the
    resulting file owner) - the two differ in this real captured shape
    (root via sudo vs. the real human operator, hermes)."""
    raw = RealWazuhEventSource._hit_to_raw_event(
        _syscheck_hit(event="modified", path="/srv/app-config/airdr-detect.conf")
    )
    assert raw.process_id == 327638
    assert raw.process_name == "/usr/bin/tee"
    assert raw.user_id == "1008"


def test_syscheck_alert_never_sets_honey_file_rule_id():
    """rule 550 (generic syscheck) is never in HONEY_FILE_RULE_IDS - this
    signal stays independent of the honey-file bypass path."""
    raw = RealWazuhEventSource._hit_to_raw_event(
        _syscheck_hit(event="modified", path="/srv/app-config/airdr-detect.conf")
    )
    assert raw.rule_id == "550"
    assert raw.honey_file_triggered is False


# ---------------------------------------------------------------------------
# src_ip/dest_ip sanitization - real incident found live on airdr-detect
# (2026-11-14): Wazuh's own decoder emits the literal sentinel string "?" for
# `data.srcip`/`data.dstip` on alerts with no real network context. Before
# this fix that string flowed straight through to
# ai-rdr-raw-wazuh-logs-*'s `src_ip` field (OpenSearch type `ip`), which
# rejected it with mapper_parsing_exception - and because
# OpenSearchEventWriter.flush() raises on ANY bulk-item failure, BEFORE
# run_once() advances the checkpoint, this single poisoned document blocked
# the checkpoint forever: every 10s retry re-read and re-scored the exact
# same batch, never writing any of it, for ~16 hours straight (658 failed
# runs in just the last hour of that outage) until fixed.
# ---------------------------------------------------------------------------


def _hit_with_ips(src_ip: str | None, dst_ip: str | None) -> dict:
    hit = _hit(rule_id="5501", syscall="", file_name="", key="")
    hit["_source"]["data"] = {"srcip": src_ip, "dstip": dst_ip}
    return hit


def test_sentinel_question_mark_src_ip_is_sanitized_to_none():
    """The exact real-world value that caused the 2026-11-14 outage."""
    raw = RealWazuhEventSource._hit_to_raw_event(_hit_with_ips(src_ip="?", dst_ip=None))
    assert raw.src_ip is None


def test_sentinel_question_mark_dest_ip_is_sanitized_to_none():
    raw = RealWazuhEventSource._hit_to_raw_event(_hit_with_ips(src_ip=None, dst_ip="?"))
    assert raw.dest_ip is None


def test_valid_ipv4_src_ip_passes_through_unchanged():
    raw = RealWazuhEventSource._hit_to_raw_event(_hit_with_ips(src_ip="10.20.0.64", dst_ip=None))
    assert raw.src_ip == "10.20.0.64"


def test_valid_ipv6_dest_ip_passes_through_unchanged():
    raw = RealWazuhEventSource._hit_to_raw_event(_hit_with_ips(src_ip=None, dst_ip="::1"))
    assert raw.dest_ip == "::1"


def test_empty_string_and_missing_ip_fields_are_both_none():
    raw = RealWazuhEventSource._hit_to_raw_event(_hit_with_ips(src_ip="", dst_ip=None))
    assert raw.src_ip is None
    assert raw.dest_ip is None
