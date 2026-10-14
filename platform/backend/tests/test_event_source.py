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
