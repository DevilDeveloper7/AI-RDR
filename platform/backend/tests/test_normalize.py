"""
Direct tests for backend/irdp/normalize.py's `is_fs_relevant()` - the real
gate (used by backend/irdp/pipeline.py's `process_batch()`) deciding
whether a RawEvent produces an ai-rdr-fs-events-* document at all.

Real gap found and fixed (task 4.1's FIM whodata signal, found during the
capacity/load test, 2026-10-22 - planning/capacity-load-test-spec.md):
`is_fs_relevant()` previously only checked the honey-file-specific
conditions (`honey_file_triggered`/`rule_id in HONEY_FILE_RULE_IDS`), a
narrower, separate check from `_infer_tier1_event_type`'s own gate (which
already included `raw.auditd_syscall`). A native Wazuh syscheck/FIM-whodata
alert sets `auditd_syscall` (via event_source.py's own syscheck-detail
branch - see test_event_source.py) but is never honey-file-rule-triggered,
so it never produced an fs_event document at all before this fix, and
therefore never fed the ML engine's windowed scoring.
"""

from __future__ import annotations

from backend.irdp.event_source import RawEvent
from backend.irdp.normalize import is_fs_relevant


def _raw(**overrides) -> RawEvent:
    defaults = dict(
        kind="wazuh_alert",
        timestamp="2026-10-22T00:00:00Z",
        host_id="airdr-target",
        honey_file_triggered=False,
        rule_id="5501",
        auditd_syscall=None,
    )
    defaults.update(overrides)
    return RawEvent(**defaults)


def test_fs_event_kind_is_always_relevant():
    assert is_fs_relevant(_raw(kind="fs_event")) is True


def test_honey_file_triggered_is_relevant():
    assert is_fs_relevant(_raw(honey_file_triggered=True)) is True


def test_honey_file_rule_id_is_relevant_even_without_the_flag():
    assert is_fs_relevant(_raw(rule_id="100100")) is True


def test_syscheck_whodata_event_with_auditd_syscall_is_relevant():
    """The real fix: a native FIM-whodata alert (rule 550, never
    honey-file-triggered) must still produce an fs_event - it has real
    fs-event detail (auditd_syscall set by event_source.py's own
    syscheck-detail branch), it just didn't arrive via the honey-file
    bypass path."""
    assert is_fs_relevant(_raw(rule_id="550", auditd_syscall="write")) is True


def test_generic_alert_with_no_fs_detail_at_all_is_not_relevant():
    """A plain Wazuh alert (e.g. a sudo/PAM login notice) with no real
    fs-event detail must not produce a fabricated fs_event."""
    assert is_fs_relevant(_raw(rule_id="5402", auditd_syscall=None)) is False
