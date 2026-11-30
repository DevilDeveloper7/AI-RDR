"""
Tests for ml_pipeline/faust_app/app.py's host-level burst corroboration
(task "investigate the ML burst-detection gap", 2026-11-24) -
_has_file_behavior_signal(), _record_and_count_host_burst(), and their
wiring into score_window()'s own fuse() call.

See backend/tests/test_burst_corroboration.py for fuse()'s own escalation
rule (unit-tested there against the real, unmodified function); this file
covers the Faust-side mechanism that decides WHEN to pass a
BurstCorroborationResult into fuse() at all.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Tuple

import pytest

from ml_pipeline.faust_app import app as faust_app
from ml_pipeline.faust_app.records import Detection


@pytest.fixture(autouse=True)
def _no_real_threat_intel_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "VIRUSTOTAL_API_KEY",
        "THREAT_INTEL_OPENSEARCH_HOST",
        "THREAT_INTEL_OPENSEARCH_USER",
        "THREAT_INTEL_OPENSEARCH_PASSWORD",
        "THREAT_INTEL_OPENSEARCH_PORT",
    ):
        monkeypatch.delenv(key, raising=False)
    faust_app._threat_intel_client.cache_clear()
    yield
    faust_app._threat_intel_client.cache_clear()


@pytest.fixture(autouse=True)
def _clean_host_burst_state() -> None:
    """_host_file_activity is module-level, shared process-wide state (by
    design - see its own comment) - reset it before AND after every test
    in this file so tests never see another test's recorded activity."""
    faust_app._host_file_activity.clear()
    yield
    faust_app._host_file_activity.clear()


def _window_key(host: str, pid: int) -> Tuple[Tuple[str, int], Tuple[float, float]]:
    """The real shape `on_window_close` hands `score_window()` for a
    `.tumbling()`-windowed Table like `entity_windows`: `(real_key,
    window_range)`, NOT a flat `(host, pid)` pair - this is exactly the
    bug this test file's own corroboration tests exist to catch, and
    using the flat shape here would silently re-mask it (root/
    ai-rdr-backend#2 follow-on; see `score_window()`'s own docstring,
    "Real bug this fixes"). The window-range values are placeholders -
    `score_window()` computes its own window bounds from the events'
    timestamps, never from this tuple."""
    return (host, pid), (0.0, 30.0)


def _write_open_event(ts: str, *, hostname: str, pid: int, fd_name: str, cmdline: str):
    from ml_pipeline.faust_app.records import FalcoEvent

    return FalcoEvent(
        output=f"{ts}: Notice AIRDR ransomware-pattern write ...",
        priority="Critical",
        rule=faust_app.RULE_WRITE_OPEN,
        time=ts,
        hostname=hostname,
        output_fields={
            "proc.exe": "/usr/bin/bash",
            "proc.pid": pid,
            "proc.cmdline": cmdline,
            "proc.pname": "bash",
            "fd.name": fd_name,
        },
    )


# ---------------------------------------------------------------------------
# _has_file_behavior_signal() - the duplicated, safety-critical heuristic
# ---------------------------------------------------------------------------


def test_has_file_behavior_signal_true_for_nonzero_file_mod_rate() -> None:
    assert faust_app._has_file_behavior_signal({"file_mod_rate": 2.0}) is True


def test_has_file_behavior_signal_true_for_nonzero_rename_rate() -> None:
    assert faust_app._has_file_behavior_signal({"rename_rate": 1.0}) is True


def test_has_file_behavior_signal_true_for_file_event_mask_bit() -> None:
    assert faust_app._has_file_behavior_signal({"event_mask": faust_app._FILE_BEHAVIOR_MASK}) is True


def test_has_file_behavior_signal_false_for_empty_row() -> None:
    assert faust_app._has_file_behavior_signal({}) is False


def test_has_file_behavior_signal_false_for_non_file_event_mask_only() -> None:
    # The exact real production false-positive shape ml_scoring.py's own
    # docstring documents (AUTH+ANOMALY_OTHER bits, zero FILE_* bits) -
    # reproduced here too, since this is a duplicated copy of that same
    # safety gate and must behave identically.
    assert faust_app._has_file_behavior_signal({"event_mask": (1 << 11) | (1 << 12)}) is False


# ---------------------------------------------------------------------------
# _counts_toward_host_burst() - the stricter gate added 2026-11-29 (see its
# own comment for the real mistargeting bug this fixes: a single trivial
# touch like sshd's own one-event /proc/self/oom_score_adj write-open used
# to be enough to count toward the burst tally).
# ---------------------------------------------------------------------------


def test_counts_toward_host_burst_true_at_the_event_floor() -> None:
    assert faust_app._counts_toward_host_burst({"n_events": 3}) is True


def test_counts_toward_host_burst_true_above_the_event_floor() -> None:
    assert faust_app._counts_toward_host_burst({"n_events": 197}) is True


def test_counts_toward_host_burst_false_for_a_single_event() -> None:
    # The real sshd false-positive shape from 2026-11-29: one event, a
    # nonzero file_mod_rate (a short-window-denominator artifact, not
    # genuine repeated activity) - must not count toward the tally even
    # though _has_file_behavior_signal() itself would say yes.
    assert faust_app._counts_toward_host_burst({"n_events": 1, "file_mod_rate": 6.0}) is False
    assert faust_app._has_file_behavior_signal({"n_events": 1, "file_mod_rate": 6.0}) is True


def test_counts_toward_host_burst_false_for_missing_n_events() -> None:
    assert faust_app._counts_toward_host_burst({}) is False


# ---------------------------------------------------------------------------
# _record_and_count_host_burst()
# ---------------------------------------------------------------------------


def test_record_and_count_starts_at_one_for_a_single_entity() -> None:
    count = faust_app._record_and_count_host_burst("airdr-target", 100, now=0.0)
    assert count == 1


def test_record_and_count_counts_distinct_entities_on_the_same_host() -> None:
    faust_app._record_and_count_host_burst("airdr-target", 100, now=0.0)
    faust_app._record_and_count_host_burst("airdr-target", 200, now=1.0)
    count = faust_app._record_and_count_host_burst("airdr-target", 300, now=2.0)
    assert count == 3


def test_record_and_count_does_not_double_count_the_same_entity() -> None:
    faust_app._record_and_count_host_burst("airdr-target", 100, now=0.0)
    count = faust_app._record_and_count_host_burst("airdr-target", 100, now=1.0)
    assert count == 1


def test_record_and_count_keeps_hosts_separate() -> None:
    faust_app._record_and_count_host_burst("airdr-target", 100, now=0.0)
    count = faust_app._record_and_count_host_burst("some-other-host", 200, now=1.0)
    assert count == 1


def test_record_and_count_prunes_entries_older_than_the_burst_window() -> None:
    faust_app._record_and_count_host_burst("airdr-target", 100, now=0.0)
    faust_app._record_and_count_host_burst("airdr-target", 200, now=1.0)
    # Well past _HOST_BURST_WINDOW_SECONDS (180.0) later - both earlier
    # entries should have aged out, leaving only this new one.
    count = faust_app._record_and_count_host_burst("airdr-target", 300, now=1000.0)
    assert count == 1


def test_record_and_count_covers_the_real_measured_window_close_spread() -> None:
    # Regression pin for the real bug found 2026-11-24 re-running the
    # Atomic Red Team T1486 test live: 3 real gpg write-open PIDs on the
    # same host, each independently qualifying via
    # _has_file_behavior_signal(), had their Faust windows close 62.2s
    # apart (10977 -> 10967, confirmed from the live ActionRecord
    # timestamps) even though the real Falco events were ~12s apart in
    # wall-clock time - entirely a faust table_cleanup_interval/window-
    # expiry artifact, not real-world timing. The OLD 60.0s constant
    # missed this by ~2.2s; _HOST_BURST_WINDOW_SECONDS (180.0) must cover
    # it with real margin.
    faust_app._record_and_count_host_burst("airdr-target", 10977, now=0.0)
    faust_app._record_and_count_host_burst("airdr-target", 10986, now=41.9)
    count = faust_app._record_and_count_host_burst("airdr-target", 10967, now=62.2)
    assert count == 3


def test_record_and_count_treats_missing_pid_as_one_entity() -> None:
    faust_app._record_and_count_host_burst("airdr-target", None, now=0.0)
    count = faust_app._record_and_count_host_burst("airdr-target", None, now=1.0)
    assert count == 1  # same "unknown" bucket, not double-counted


# ---------------------------------------------------------------------------
# End-to-end through score_window() - the real fuse() wiring, real events
# ---------------------------------------------------------------------------


def _fire_burst_window(host: str, pid: int, sent: List[Dict[str, Any]]) -> Detection:
    """Same real multi-write-event burst
    test_score_window_produces_one_detection_with_real_score uses to get a
    real, non-trivial (file-behavior-signal-satisfying) feature vector out
    of the real v5 model - reused here for a DIFFERENT (host, pid) each
    call to simulate several distinct short-lived processes hitting the
    same host."""
    events = [
        _write_open_event(
            "2026-11-24T12:00:00.100000000Z", hostname=host, pid=pid, fd_name="/root/a.docx", cmdline="encrypt --a",
        ),
        _write_open_event(
            "2026-11-24T12:00:05.200000000Z", hostname=host, pid=pid, fd_name="/root/b.xlsx", cmdline="encrypt --b",
        ),
        _write_open_event(
            "2026-11-24T12:00:10.300000000Z", hostname=host, pid=pid, fd_name="/root/c.pdf", cmdline="encrypt --c",
        ),
        _write_open_event(
            "2026-11-24T12:00:15.400000000Z", hostname=host, pid=pid, fd_name="/root/x.GNNCRY", cmdline="encrypt --d",
        ),
    ]
    before = len(sent)
    asyncio.run(faust_app.score_window(_window_key(host, pid), events))
    assert len(sent) == before + 1
    return sent[-1]["value"]


def test_third_distinct_process_on_the_same_host_gets_burst_corroboration(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: List[Dict[str, Any]] = []
    monkeypatch.setattr(faust_app.detections_topic, "send_soon", lambda **kwargs: sent.append(kwargs))

    host = "airdr-target"

    d1 = _fire_burst_window(host, 9001, sent)
    assert "host_burst" not in d1.trigger_payload.get("signals", [])

    d2 = _fire_burst_window(host, 9002, sent)
    assert "host_burst" not in d2.trigger_payload.get("signals", [])

    # Third distinct process with real file activity within the burst
    # window - _HOST_BURST_MIN_DISTINCT_ENTITIES (3) reached.
    d3 = _fire_burst_window(host, 9003, sent)
    assert "host_burst" in d3.trigger_payload.get("signals", [])


def test_burst_corroboration_is_per_host_not_global(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: List[Dict[str, Any]] = []
    monkeypatch.setattr(faust_app.detections_topic, "send_soon", lambda **kwargs: sent.append(kwargs))

    # Two distinct processes on airdr-target, one on a different host -
    # airdr-target itself never reaches 3 distinct entities, so it must
    # NOT get burst corroboration just because some OTHER host also had
    # activity.
    _fire_burst_window("airdr-target", 9101, sent)
    _fire_burst_window("airdr-target", 9102, sent)
    other_host_detection = _fire_burst_window("airdr-other-host", 9201, sent)
    last_airdr_target_detection = _fire_burst_window("airdr-target", 9103, sent)

    assert "host_burst" not in other_host_detection.trigger_payload.get("signals", [])
    # airdr-target now legitimately has 3 distinct entities of its own
    # (9101, 9102, 9103) - this one SHOULD show burst corroboration.
    assert "host_burst" in last_airdr_target_detection.trigger_payload.get("signals", [])


def test_single_event_noise_does_not_feed_the_burst_tally(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression test for the real 2026-11-29 mistargeting bug: a flood
    of trivial, single-event touches (sshd logins, one-off container
    churn - exactly what a real host produces constantly) must NOT by
    itself manufacture burst corroboration for some unrelated entity. Only
    genuinely multi-event activity should count toward the tally."""
    sent: List[Dict[str, Any]] = []
    monkeypatch.setattr(faust_app.detections_topic, "send_soon", lambda **kwargs: sent.append(kwargs))

    host = "airdr-target"

    def _fire_single_event_window(pid: int) -> Detection:
        events = [
            _write_open_event(
                "2026-11-24T12:00:00.100000000Z",
                hostname=host, pid=pid, fd_name="/proc/self/oom_score_adj", cmdline="sshd -D -R",
            ),
        ]
        before = len(sent)
        asyncio.run(faust_app.score_window(_window_key(host, pid), events))
        assert len(sent) == before + 1
        return sent[-1]["value"]

    _fire_single_event_window(9301)
    _fire_single_event_window(9302)
    # A 4th, genuinely-busy entity would once have been the "3rd distinct
    # entity" riding on top of the first 3 noise touches - with the
    # stricter gate, none of the single-event touches registered at all,
    # so this one has no burst corroboration to inherit.
    quiet_fourth = _fire_single_event_window(9303)
    assert "host_burst" not in quiet_fourth.trigger_payload.get("signals", [])
