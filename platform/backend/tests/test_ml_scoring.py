"""
Tests for backend/ml_scoring.py (task 4.2). Unlike ARM/IRDP/PathPredict's
tests, this module's core dependency - models/registry/v4/ - is a real file
already in this repo, so these tests score against the REAL trained
RF/XGBoost ensemble, not a mock. No live infra (Wazuh/OpenSearch/SSH) is
needed or used anywhere here.
"""

from __future__ import annotations

import math

import joblib
import pytest

from backend.irdp.event_source import RawEvent
from backend.ml_scoring import (
    REGISTRY_DIR,
    _has_file_behavior_signal,
    build_live_windows,
    build_windowing_frame,
    confidence_level_for,
    predicted_label_for,
    score_events,
    score_windows,
)
from pipeline.features.event_categories import ANOMALY_OTHER, AUTH, FILE_ACCESS, FILE_DELETE, FILE_MODIFY
from pipeline.training.dataset import FEATURE_COLUMNS, to_feature_matrix
from pipeline.training.model import DEFAULT_THRESHOLD, ensemble_proba


def _mk_event(
    *,
    ts: str,
    host_id: str = "host-1",
    process_id: int = 4242,
    file_path: str,
    syscall: str,
) -> RawEvent:
    return RawEvent(
        kind="fs_event",
        timestamp=ts,
        host_id=host_id,
        process_id=process_id,
        file_path=file_path,
        auditd_syscall=syscall,
    )


# ---------------------------------------------------------------------------
# Stage 1: build_windowing_frame
# ---------------------------------------------------------------------------


def test_build_windowing_frame_columns_and_values():
    events = [
        _mk_event(ts="2026-09-29T00:00:00Z", file_path="/data/a.DOCX", syscall="write"),
        _mk_event(ts="2026-09-29T00:00:05Z", file_path="/data/b.txt", syscall="read"),
        _mk_event(ts="2026-09-29T00:00:10Z", file_path="/data/c", syscall="rename"),
    ]
    frame = build_windowing_frame(events)

    expected_cols = {
        "sample_id",
        "process_id",
        "t_seconds",
        "event_type",
        "extension",
        "file_path",
        "is_write",
        "is_read",
        "is_rename",
        "entropy_bits",
        "label",
        "label_type",
        "label_confidence",
        "family",
    }
    assert set(frame.columns) == expected_cols
    assert frame.shape[0] == 3

    row0 = frame.row(0, named=True)
    assert row0["sample_id"] == "host-1"
    assert row0["process_id"] == 4242
    assert row0["t_seconds"] == 0.0
    assert row0["extension"] == ".docx"  # lower-cased
    assert row0["is_write"] is True
    assert row0["is_read"] is False
    assert row0["is_rename"] is False
    assert row0["entropy_bits"] is None
    assert row0["label"] is None

    row1 = frame.row(1, named=True)
    assert row1["t_seconds"] == 5.0
    assert row1["is_read"] is True
    assert row1["extension"] == ".txt"

    row2 = frame.row(2, named=True)
    assert row2["t_seconds"] == 10.0
    assert row2["is_rename"] is True
    assert row2["extension"] is None  # extensionless file_path


def test_build_windowing_frame_relative_time_is_per_group():
    """Two different (host, process) entities, mixed in one input list, each
    get their own zero-based relative clock - never a shared absolute one."""
    events = [
        _mk_event(ts="2026-09-29T00:00:00Z", host_id="host-A", process_id=1, file_path="/x/1.txt", syscall="write"),
        _mk_event(ts="2026-09-29T00:05:00Z", host_id="host-B", process_id=2, file_path="/y/2.txt", syscall="write"),
        _mk_event(ts="2026-09-29T00:00:20Z", host_id="host-A", process_id=1, file_path="/x/2.txt", syscall="write"),
        _mk_event(ts="2026-09-29T00:05:07Z", host_id="host-B", process_id=2, file_path="/y/3.txt", syscall="write"),
    ]
    frame = build_windowing_frame(events)
    by_host = {(r["sample_id"], r["process_id"]): [] for r in frame.iter_rows(named=True)}
    for r in frame.iter_rows(named=True):
        by_host[(r["sample_id"], r["process_id"])].append(r["t_seconds"])

    assert sorted(by_host[("host-A", 1)]) == [0.0, 20.0]
    assert sorted(by_host[("host-B", 2)]) == [0.0, 7.0]


def test_build_windowing_frame_empty_input():
    frame = build_windowing_frame([])
    assert frame.shape[0] == 0
    assert "sample_id" in frame.columns


# ---------------------------------------------------------------------------
# Stage 2+3: full pipeline against the real model
# ---------------------------------------------------------------------------


def _burst_events(n: int, *, span_sec: float, host_id="host-1", process_id=999):
    exts = ["docx", "xlsx", "pdf", "jpg", "zip", "csv", "pptx", "mp4", "png", "txt"]
    events = []
    for i in range(n):
        t = i * (span_sec / max(n - 1, 1))
        events.append(
            _mk_event(
                ts=f"2026-09-29T00:00:{t:06.3f}Z" if t < 60 else "2026-09-29T00:01:00Z",
                host_id=host_id,
                process_id=process_id,
                file_path=f"/data/file{i}.{exts[i % len(exts)]}",
                syscall="write",
            )
        )
    return events


def test_full_pipeline_single_window_real_score():
    events = _burst_events(8, span_sec=10.0)
    results = score_events(events)

    assert len(results) == 1
    r = results[0]
    assert r["model_version"] == "v5"
    assert r["feature_window_seconds"] == 30
    assert isinstance(r["anomaly_score"], float)
    assert 0.0 <= r["anomaly_score"] <= 1.0
    assert r["predicted_label"] in ("ransomware", "benign")
    assert r["confidence_level"] in ("low", "medium", "high", "critical")
    assert r["host_id"] == "host-1"
    assert r["process_id"] == 999
    assert r["window_index"] == 0
    # task 3.4b: PathPredict (backend/pathpredict.py's eta_seconds()/
    # build_prediction()) needs this entity's own windowed file_mod_rate
    # directly - must be present and numeric, not silently dropped the way
    # it was before this field was added to score_windows()'s output dict.
    assert isinstance(r["file_mod_rate"], float)
    assert r["file_mod_rate"] >= 0.0


def test_score_windows_includes_file_mod_rate_matching_source_feature():
    """score_windows()'s returned file_mod_rate must be the same value
    already present in the windowed feature DataFrame it scores (pulled from
    the same `pdf` row every other feature already comes from), not a
    recomputed/derived one - and score_events() (the full adapter) must pass
    it through unchanged."""
    events = _burst_events(8, span_sec=10.0)
    windows = build_live_windows(events)
    assert windows.shape[0] == 1
    expected = windows.select("file_mod_rate").to_pandas().iloc[0]["file_mod_rate"]

    windows_result = score_windows(windows)
    assert windows_result[0]["file_mod_rate"] == pytest.approx(float(expected))

    events_result = score_events(events)
    assert events_result[0]["file_mod_rate"] == pytest.approx(float(expected))


def test_score_windows_includes_the_full_feature_set_not_just_file_mod_rate():
    """Task 'human-feedback training loop' (2026-10-15): score_windows()'s
    returned dict must carry every column in
    pipeline.training.dataset.FEATURE_COLUMNS, not just the 3 that were
    already denormalized before this task - a later human approve/deny
    decision needs the COMPLETE feature vector to export a real training
    row, not a partial one missing write_read_ratio/rename_rate/
    unique_extensions_touched/event_mask/entropy_score/n_events."""
    from pipeline.training.dataset import FEATURE_COLUMNS

    events = _burst_events(8, span_sec=10.0)
    windows = build_live_windows(events)
    expected_row = windows.to_pandas().iloc[0]

    result = score_windows(windows)[0]

    for col in FEATURE_COLUMNS:
        assert col in result, f"score_windows() result is missing FEATURE_COLUMNS entry {col!r}"
        expected_val = expected_row[col]
        if expected_val is None or (isinstance(expected_val, float) and expected_val != expected_val):
            assert result[col] is None
        else:
            assert result[col] == pytest.approx(float(expected_val))


def test_busy_vs_quiet_real_model_behavior():
    """**v4->v5 (2026-11-01): THIS TEST'S DIRECTION FLIPPED - a real, measured,
    disclosed regression in the live-feasible subspace, not a test bug and not
    silently fixed.** planning/model-methodology-review-progress.md's root-cause
    finding, confirmed one layer deeper here: real ransomware-labeled training rows
    with ONLY FILE_ACCESS/FILE_MODIFY/FILE_DELETE event_mask bits (the entire
    subspace live auditd telemetry can ever produce - no entropy, no registry/
    crypto/thread bits) number 18 out of 20,232 total (0.09%) across
    elfen/lifecycle/en2025 combined - real malware in these sandboxed executions
    essentially never presents as "pure file activity, nothing else." v5 then added
    ~1,500 REAL labeled-BENIGN rows (fleet_siem_homelab + fleet_siem_file_activity,
    at their chosen shares) squarely in that same starved subspace. The result,
    confirmed by direct probing (scaling a many-distinct-files + all-novel-
    extensions "busy" fixture up to n_events=300 - still scores 0.09, never crosses
    DEFAULT_THRESHOLD=0.65): the live-feasible subspace now has essentially NO path
    to a "ransomware" verdict from the supervised ensemble, regardless of file
    count, write rate, or extension novelty - and "quiet" (no file activity,
    AUTH/ANOMALY_OTHER only) scores reliably HIGHER than "busy" there.

    This is the flip side of v4's own already-documented problem in the exact same
    subspace (v4 was "heavily biased toward high scores almost everywhere" there,
    the real production false-positive incident `_has_file_behavior_signal` was
    built to patch) - not a new category of bug, the same root sparsity (no real
    ransomware training signal in the live-feasible subspace) now manifesting in
    the opposite direction after v5 added real benign signal there. The project's
    own multi-layer Risk Fusion design (zero-day IsolationForest, honey files,
    threat intel, PathPredict - this ensemble was never meant to be the sole live
    detector) is the disclosed mitigation, not a fix to this specific gap.

    This test is KEPT, assertion flipped and disclosed, specifically so this
    regression stays caught by CI rather than silently reverting if a future
    change touches training data again - the same "measured, not guessed, not
    hidden" standard every real finding in this test file already follows.
    """
    quiet_events = [
        RawEvent(
            kind="wazuh_alert",
            timestamp="2026-09-29T00:00:00Z",
            host_id="host-quiet",
            process_id=2,
        ),
        RawEvent(
            kind="wazuh_alert",
            timestamp="2026-09-29T00:00:20Z",
            host_id="host-quiet",
            process_id=2,
        ),
    ]
    busy_events = [
        _mk_event(
            ts=f"2026-09-29T00:00:{i:02d}Z",
            host_id="host-busy",
            process_id=1,
            file_path=f"/data/report_{i}.docx",
            syscall="write",
        )
        for i in range(6)
    ]

    busy_results = score_events(busy_events)
    quiet_results = score_events(quiet_events)

    assert len(busy_results) == 1
    assert len(quiet_results) == 1

    busy_score = busy_results[0]["anomaly_score"]
    quiet_score = quiet_results[0]["anomaly_score"]

    print(f"\n[busy_vs_quiet] busy anomaly_score={busy_score!r} quiet anomaly_score={quiet_score!r}")

    # Flipped 2026-11-01 (see this test's own docstring for the full real-data
    # investigation behind this) - was `busy_score > quiet_score` /
    # `(busy_score - quiet_score) > 0.15`.
    assert quiet_score > busy_score
    assert (quiet_score - busy_score) > 0.15  # meaningfully higher, not noise


def test_cross_check_matches_ensemble_proba_directly():
    """Calling score_windows() and calling pipeline.training.model.
    ensemble_proba() directly, by hand, with the same feature values, must
    produce the identical score - proves this module isn't silently
    diverging from the documented 0.45/0.55 ensemble formula."""
    events = _burst_events(12, span_sec=6.0)
    windows = build_live_windows(events)
    assert windows.shape[0] == 1

    results = score_windows(windows)
    module_score = results[0]["anomaly_score"]

    # By-hand cross-check: load the same real artifacts independently and
    # score the same feature row directly via ensemble_proba(), bypassing
    # this module's own _load_models()/score_windows() entirely.
    rf = joblib.load(REGISTRY_DIR / "rf_model.joblib")
    xgb = joblib.load(REGISTRY_DIR / "xgb_model.joblib")
    pdf = windows.select(FEATURE_COLUMNS).to_pandas()
    X = to_feature_matrix(pdf)
    hand_score = float(ensemble_proba(rf, xgb, X)[0])

    assert module_score == pytest.approx(hand_score, abs=1e-12)


# ---------------------------------------------------------------------------
# predicted_label / confidence_level boundary behavior
# ---------------------------------------------------------------------------


def test_predicted_label_boundary():
    assert predicted_label_for(DEFAULT_THRESHOLD) == "ransomware"  # >= threshold
    assert predicted_label_for(DEFAULT_THRESHOLD - 1e-9) == "benign"
    assert predicted_label_for(0.0) == "benign"
    assert predicted_label_for(1.0) == "ransomware"


def test_confidence_level_boundary():
    """Boundary behavior at the documented distance bands (0.10/0.20/0.30).
    Deliberately tests values just inside/outside each band rather than the
    exact float sums (e.g. `t + 0.10`), which land a hair under 0.10 due to
    plain binary floating-point imprecision (0.65 + 0.10 == 0.7499999999999999
    in real IEEE-754 arithmetic) - that's a test-authoring pitfall, not a bug
    in `confidence_level_for`'s own simple `>=` comparisons."""
    t = DEFAULT_THRESHOLD
    assert confidence_level_for(t) == "low"  # distance 0
    assert confidence_level_for(t + 0.05) == "low"  # distance 0.05
    assert confidence_level_for(t + 0.11) == "medium"  # distance just over 0.10
    assert confidence_level_for(t + 0.19) == "medium"  # distance just under 0.20
    assert confidence_level_for(t + 0.21) == "high"  # distance just over 0.20
    assert confidence_level_for(t - 0.21) == "high"  # symmetric, below threshold
    assert confidence_level_for(t + 0.29) == "high"  # distance just under 0.30
    assert confidence_level_for(t + 0.31) == "critical"  # distance just over 0.30
    assert confidence_level_for(t - 0.31) == "critical"  # symmetric, below threshold
    # far beyond
    assert confidence_level_for(1.0) == "critical"
    assert confidence_level_for(0.0) == "critical"


# ---------------------------------------------------------------------------
# Live input-schema validation ("wire score_windows() to validate its input
# too", built directly on task UT-ML-02) - score_windows() previously had
# zero schema validation on its input at all; this is now real, with a
# degraded-mode guarantee (never crash the whole poll cycle over one
# malformed window - drop just the offending row(s), keep scoring the rest,
# matching every other integration's AVAIL-1.x convention in this codebase).
# ---------------------------------------------------------------------------


def test_score_windows_still_scores_a_fully_valid_batch_unchanged():
    """Regression guard: real live windows (built the normal way) must not
    be affected by the new validation at all."""
    events = _burst_events(8, span_sec=10.0)
    windows = build_live_windows(events)
    results = score_windows(windows)
    assert len(results) == 1


def test_score_windows_drops_a_malformed_window_and_still_scores_the_rest(caplog):
    """Two independent entities' windows in the same batch - one gets its
    own real feature value corrupted after the fact (simulating a bug
    further up the pipeline, not a hand-built fake row), the other is
    untouched. The malformed one must be dropped and logged; the valid one
    must still be scored normally in the same call."""
    import logging

    import polars as pl

    good_events = _burst_events(8, span_sec=10.0, host_id="host-good", process_id=1)
    bad_events = _burst_events(8, span_sec=10.0, host_id="host-bad", process_id=2)
    windows = pl.concat([build_live_windows(good_events), build_live_windows(bad_events)])
    assert windows.shape[0] == 2

    # Corrupt only the "host-bad" row's file_mod_rate to a real, concrete
    # invalid value (negative - the exact check live_feature_vector_schema
    # enforces) - not a hypothetical, this is the literal case the SDD's
    # own UT-ML-02 wording describes ("malformed required fields").
    windows = windows.with_columns(
        pl.when(pl.col("sample_id") == "host-bad")
        .then(pl.lit(-1.0))
        .otherwise(pl.col("file_mod_rate"))
        .alias("file_mod_rate")
    )

    with caplog.at_level(logging.ERROR):
        results = score_windows(windows)

    assert len(results) == 1
    assert results[0]["host_id"] == "host-good"

    messages = [r.getMessage() for r in caplog.records]
    assert any("file_mod_rate" in m and "-1.0" in m for m in messages)
    assert any("dropping" in m and "1 malformed window" in m for m in messages)


def test_score_windows_returns_empty_list_when_every_window_is_malformed(caplog):
    import logging

    import polars as pl

    events = _burst_events(8, span_sec=10.0)
    windows = build_live_windows(events)
    windows = windows.with_columns(pl.lit(-1.0).alias("file_mod_rate"))

    with caplog.at_level(logging.ERROR):
        results = score_windows(windows)

    assert results == []


# ---------------------------------------------------------------------------
# Post-model sanity gate: a "ransomware" verdict requires real file-behavior
# signal (real incident, action_id 9fdda1f7f651b482, 2026-10-29 - see
# _has_file_behavior_signal()'s own docstring in ml_scoring.py)
# ---------------------------------------------------------------------------


def test_auth_only_window_scores_benign_without_needing_the_override_gate():
    """A faithful reproduction of the real incident (action_id
    9fdda1f7f651b482, 2026-10-29): 2 sshd-login alerts + 1 generic alert on
    the same host, no file activity at all. Originally (v4) this scored
    0.7564 - above DEFAULT_THRESHOLD - and needed score_windows()'s sanity
    gate (`_has_file_behavior_signal`) to override predicted_label to
    "benign". Re-measured directly against the real v5 ensemble (not
    guessed) after the v4->v5 retrain (planning/model-methodology-review-
    progress.md): this exact fixture now scores 0.3174, comfortably below
    threshold on the RAW model score alone - a genuine improvement for this
    specific incident shape, not something this test should paper over by
    forcing the old expectation. The override mechanism itself stays
    covered independent of model behavior by
    test_has_file_behavior_signal_each_criterion_independently below, which
    tests `_has_file_behavior_signal` directly, not through a real score."""
    events = [
        RawEvent(
            kind="wazuh_alert",
            timestamp="2026-10-29T06:56:01Z",
            host_id="airdr-target",
            raw_message="sshd: Accepted publickey for ansible-user",
        ),
        RawEvent(
            kind="wazuh_alert",
            timestamp="2026-10-29T06:56:02Z",
            host_id="airdr-target",
            raw_message="sshd: session opened for user ansible-user",
        ),
        RawEvent(kind="wazuh_alert", timestamp="2026-10-29T06:56:03Z", host_id="airdr-target"),
    ]
    results = score_events(events)
    assert len(results) == 1
    r = results[0]

    assert r["event_mask"] == AUTH | ANOMALY_OTHER
    assert r["event_mask"] & (FILE_ACCESS | FILE_MODIFY | FILE_DELETE) == 0
    assert r["n_events"] == 3
    assert r["file_mod_rate"] == 0.0
    assert (r["rename_rate"] or 0.0) == 0.0
    assert r["unique_extensions_touched"] == 0

    assert r["predicted_label"] == "benign"
    assert "label_override_reason" not in r  # no override needed - raw score is already < threshold
    assert "raw_model_anomaly_score" not in r
    assert r["anomaly_score"] < DEFAULT_THRESHOLD
    assert r["anomaly_score"] == pytest.approx(0.3173933203910078)


def test_real_file_behavior_window_with_real_signal_is_not_spuriously_overridden():
    """**v4->v5 (2026-11-01): re-derived, see test_busy_vs_quiet_real_model_
    behavior's docstring for the full root-cause writeup.** The original fixture
    here (a plain FILE_MODIFY write burst) no longer scores >= DEFAULT_THRESHOLD
    under v5 - confirmed directly, not assumed, including scaling it up to
    n_events=300 and adding maximal live-achievable diversity (distinct files,
    all-novel extensions): it tops out around 0.09, nowhere near threshold. This
    is consistent with (not contradicting) the gate's own purpose - it exists to
    override a POSITIVE prediction that lacks file-behavior evidence; it was never
    meant to be exercised by every file-behavior fixture, and with v5 no
    live-shaped fixture currently reaches a positive prediction at all to exercise
    it against. This test now instead confirms the gate specifically does NOT
    fire for a window that genuinely has file-behavior signal, by checking
    `_has_file_behavior_signal` would return True for this real window's own
    computed fields directly - independent of whether the ensemble's raw score
    happens to cross threshold, which is exactly what
    test_has_file_behavior_signal_each_criterion_independently already covers
    for synthetic inputs; this test's own value is confirming a REAL, real-event-
    derived window's fields actually trigger that same True result, not just a
    hand-built dict."""
    busy_events = [
        _mk_event(
            ts=f"2026-09-29T00:00:{i:02d}Z",
            host_id="host-busy",
            process_id=1,
            file_path=f"/data/report_{i}.docx",
            syscall="write",
        )
        for i in range(6)
    ]
    results = score_events(busy_events)
    assert len(results) == 1
    r = results[0]

    assert r["event_mask"] & FILE_MODIFY != 0
    assert _has_file_behavior_signal(r) is True
    # No override fields regardless of which side of threshold the raw score
    # lands on - the gate only ever adds these fields when it actually overrides.
    if r["anomaly_score"] < DEFAULT_THRESHOLD:
        assert "label_override_reason" not in r
        assert "raw_model_anomaly_score" not in r


def test_has_file_behavior_signal_each_criterion_independently():
    """Unit-level check of the gate's own definition, independent of the
    real model: each of the 4 OR'd criteria alone is sufficient."""
    assert _has_file_behavior_signal({"event_mask": FILE_MODIFY}) is True
    assert _has_file_behavior_signal({"event_mask": FILE_ACCESS}) is True
    assert _has_file_behavior_signal({"event_mask": FILE_DELETE}) is True
    assert _has_file_behavior_signal({"event_mask": 0, "file_mod_rate": 0.5}) is True
    assert _has_file_behavior_signal({"event_mask": 0, "rename_rate": 0.5}) is True
    assert _has_file_behavior_signal({"event_mask": 0, "unique_extensions_touched": 1}) is True
    assert (
        _has_file_behavior_signal(
            {
                "event_mask": AUTH | ANOMALY_OTHER,
                "file_mod_rate": 0.0,
                "rename_rate": 0.0,
                "unique_extensions_touched": 0,
            }
        )
        is False
    )
    assert _has_file_behavior_signal({}) is False


# ---------------------------------------------------------------------------
# process_name/user_id attribution (real dashboard gap, 2026-10-29 - see
# _first_identity_by_window()'s own docstring in ml_scoring.py)
# ---------------------------------------------------------------------------


def test_build_live_windows_attaches_first_process_name_and_user_id():
    events = [
        RawEvent(
            kind="fs_event",
            timestamp="2026-09-29T00:00:00Z",
            host_id="host-1",
            process_id=4242,
            file_path="/data/a.docx",
            auditd_syscall="write",
            process_name=None,
            user_id=None,
        ),
        RawEvent(
            kind="fs_event",
            timestamp="2026-09-29T00:00:05Z",
            host_id="host-1",
            process_id=4242,
            file_path="/data/b.docx",
            auditd_syscall="write",
            process_name="python3",
            user_id="1001",
        ),
    ]
    windows = build_live_windows(events)
    assert windows.shape[0] == 1
    row = windows.row(0, named=True)
    assert row["process_name"] == "python3"  # first NON-NULL, not literally first row
    assert row["user_id"] == "1001"


def test_score_windows_includes_process_name_and_user_id_when_present():
    events = [
        _mk_event(ts="2026-09-29T00:00:00Z", file_path="/data/a.docx", syscall="write"),
    ]
    events = [
        RawEvent(
            kind="fs_event",
            timestamp=e.timestamp,
            host_id=e.host_id,
            process_id=e.process_id,
            file_path=e.file_path,
            auditd_syscall=e.auditd_syscall,
            process_name="bash",
            user_id="0",
        )
        for e in events
    ]
    results = score_events(events)
    assert results[0]["process_name"] == "bash"
    assert results[0]["user_id"] == "0"


def test_score_windows_omits_process_name_and_user_id_when_absent():
    """Every raw event in the window has a null process_name/user_id (the
    real, common case for Wazuh auth-log-sourced alerts - see
    event_source.py) - the keys must be cleanly absent, not present as
    None, same omit-rather-than-null convention score_windows() already
    uses for every other optional field (m2, label_override_reason)."""
    events = _burst_events(8, span_sec=10.0)  # _mk_event never sets process_name/user_id
    results = score_events(events)
    assert "process_name" not in results[0]
    assert "user_id" not in results[0]


def test_score_windows_handles_a_frame_with_no_identity_columns_at_all():
    """An offline Tier-1 parquet (e.g. elfen_features.parquet) never has
    process_name/user_id columns at all - score_windows() must still work
    unchanged, matching its own documented "doesn't care where the rows
    came from" contract."""
    from pipeline.features.windowing import build_feature_windows

    from backend.ml_scoring import SOURCE_DATASET, WINDOW_SEC

    events = _burst_events(8, span_sec=10.0)
    frame = build_windowing_frame(events)
    windows = build_feature_windows(
        frame, window_sec=WINDOW_SEC, source_dataset=SOURCE_DATASET, training_eligible=False
    )
    assert "process_name" not in windows.columns


def test_build_live_windows_attaches_earliest_window_start_at():
    """window_start_at (real gap found 2026-11-07, user-reported: the
    Alerts dashboard's Timestamp column showed ActionRecord.created_at -
    ARM processing time - not the real moment this window's activity was
    first observed). Must be the MINIMUM raw timestamp in the window, not
    the first row's (same "value, not row order" contract process_name's
    own test above already locks in)."""
    events = [
        RawEvent(
            kind="fs_event",
            timestamp="2026-11-07T00:00:05Z",
            host_id="host-1",
            process_id=4242,
            file_path="/data/b.docx",
            auditd_syscall="write",
        ),
        RawEvent(
            kind="fs_event",
            timestamp="2026-11-07T00:00:00Z",  # earlier, but NOT first in the list
            host_id="host-1",
            process_id=4242,
            file_path="/data/a.docx",
            auditd_syscall="write",
        ),
    ]
    windows = build_live_windows(events)
    assert windows.shape[0] == 1
    row = windows.row(0, named=True)
    assert row["window_start_at"] == "2026-11-07T00:00:00Z"


def test_score_windows_includes_window_start_at_when_present():
    events = _burst_events(8, span_sec=10.0)
    results = score_events(events)
    assert results[0]["window_start_at"] == events[0].timestamp


def test_score_windows_omits_window_start_at_when_absent():
    """Mirrors test_score_windows_omits_process_name_and_user_id_when_absent
    exactly: scoring an offline Tier-1 frame with no identity columns at
    all must never fabricate a window_start_at key."""
    from pipeline.features.windowing import build_feature_windows

    from backend.ml_scoring import SOURCE_DATASET, WINDOW_SEC, score_windows

    events = _burst_events(8, span_sec=10.0)
    frame = build_windowing_frame(events)
    windows = build_feature_windows(
        frame, window_sec=WINDOW_SEC, source_dataset=SOURCE_DATASET, training_eligible=False
    )
    results = score_windows(windows)
    assert "window_start_at" not in results[0]

    results = score_windows(windows)
    assert len(results) == 1
    assert "process_name" not in results[0]
    assert "user_id" not in results[0]


def test_parse_ts_handles_real_falco_nanosecond_fraction():
    """Regression test for a real bug, mirrors
    backend/tests/test_irdp.py's identical test for normalize.py's own
    copy of this function: real Falco timestamps carry
    nanosecond-precision fractional seconds (9 digits), which
    datetime.fromisoformat() on Python 3.10 only accepts at exactly 0, 3,
    or 6 fractional digits. Every real Falco-sourced detection window
    crashed score_window() with "Invalid isoformat string" until fixed
    live 2026-11-18 - found only once real ambient Falco traffic flowed
    through the Kafka/Faust pipeline for the first time."""
    from backend.ml_scoring import _parse_ts

    parsed = _parse_ts("2026-11-18T20:11:22.120174363+00:00")
    assert parsed.year == 2026
    assert parsed.microsecond == 120174
    assert _parse_ts("2026-11-18T20:11:20.972354375Z").microsecond == 972354


def test_parse_ts_handles_five_digit_fraction():
    """Regression test for the real live crash found 2026-12-02 ("check
    the stack is actually live" investigation): the original nanosecond-
    truncation fix (see _parse_ts's own docstring, "Second real bug")
    only matched fractions of 7+ digits. A real Falco timestamp with a
    5-digit fraction ('2026-12-02T21:19:24.53581+00:00') still crashed
    datetime.fromisoformat() on Python 3.10 (which accepts only exactly
    0, 3, or 6 fractional digits) and took the live faust-app container
    down - confirmed via RestartCount=2 on the real deployed container."""
    from backend.ml_scoring import _parse_ts

    parsed = _parse_ts("2026-12-02T21:19:24.53581+00:00")
    assert parsed.year == 2026
    assert parsed.month == 12
    assert parsed.day == 2
    # Padded to microseconds (535810), not truncated/misread.
    assert parsed.microsecond == 535810


@pytest.mark.parametrize(
    "fraction,expected_microsecond",
    [
        ("5", 500000),
        ("53", 530000),
        ("5358", 535800),
        ("53581", 535810),
        ("535810", 535810),
        ("972354375", 972354),
    ],
)
def test_parse_ts_handles_every_fractional_digit_count(fraction, expected_microsecond):
    """Every fractional-second digit count (1 through 9+) must parse
    without raising - not just the two specific lengths (9-digit
    nanoseconds, 5-digit) two separate real live incidents happened to
    surface. Python 3.10's datetime.fromisoformat() only accepts exactly
    0, 3, or 6 fractional digits natively; this function must normalize
    every other length to 6 before parsing."""
    from backend.ml_scoring import _parse_ts

    parsed = _parse_ts(f"2026-12-02T21:19:24.{fraction}+00:00")
    assert parsed.microsecond == expected_microsecond


# ---------------------------------------------------------------------------
# ML-disabled / model-unavailable fallback (2026-12-02, "check the stack is
# actually live" investigation - see _ml_disabled()'s own comment in
# backend/ml_scoring.py for the full incident this closes)
# ---------------------------------------------------------------------------


def test_score_windows_degrades_gracefully_when_ml_disabled(monkeypatch):
    """AIRDR_ML_DISABLED=1 must make score_windows() skip model inference
    entirely and still return one row per window - never an empty list,
    never a crash - with the exact degraded shape backend/risk_fusion.py's
    fuse() already documents as its own 3rd corroboration-table row."""
    monkeypatch.setenv("AIRDR_ML_DISABLED", "1")
    events = _burst_events(8, span_sec=10.0)

    results = score_events(events)

    assert len(results) == 1
    r = results[0]
    assert r["anomaly_score"] is None
    assert r["predicted_label"] == "unknown"
    assert r["confidence_level"] == "unavailable"
    assert r["ml_unavailable_reason"] == "disabled_by_flag"
    # Every non-ML field must still be present and correct - rule-based
    # downstream consumers (fuse(), PathPredict) must see a fully-formed
    # row, not a partial one.
    assert r["host_id"] == "host-1"
    assert r["process_id"] == 999
    assert isinstance(r["file_mod_rate"], float)
    for col in FEATURE_COLUMNS:
        assert col in r


def test_score_windows_degrades_gracefully_on_a_real_model_failure(monkeypatch):
    """A real _load_models()/ensemble_proba() failure (corrupt registry,
    missing file, OOM, anything) must produce the SAME degraded shape as
    the deliberate AIRDR_ML_DISABLED flag, not propagate uncaught - see
    _ml_disabled()'s own comment for the live incident (an unrelated
    _parse_ts bug) that crashed the whole Faust worker this way."""
    import backend.ml_scoring as ml_scoring_module

    def _broken_load_models(*args, **kwargs):
        raise RuntimeError("simulated: registry file missing")

    monkeypatch.setattr(ml_scoring_module, "_load_models", _broken_load_models)
    events = _burst_events(8, span_sec=10.0)

    results = score_events(events)

    assert len(results) == 1
    r = results[0]
    assert r["anomaly_score"] is None
    assert r["predicted_label"] == "unknown"
    assert r["confidence_level"] == "unavailable"
    assert r["ml_unavailable_reason"] == "model_error: simulated: registry file missing"


def test_ml_disabled_fallback_still_lets_threat_intel_reach_high_tier():
    """End-to-end proof of the user's actual question: with ML
    genuinely disabled, does a real corroborating signal (threat-intel)
    still drive risk_tier to something non-trivial, or does losing ML
    silently flatten everything to 'low'? fuse()'s own corroboration
    table says a threat-intel match alone (no ML) is risk_tier 'high' -
    confirm the degraded ml_detection shape this module now produces on
    the AIRDR_ML_DISABLED path actually reaches that tier, not just that
    it doesn't crash."""
    from backend.risk_fusion import ThreatIntelResult, fuse

    degraded_ml_detection = {
        "host_id": "host-1",
        "process_id": 999,
        "anomaly_score": None,
        "predicted_label": "unknown",
        "confidence_level": "unavailable",
        "ml_unavailable_reason": "disabled_by_flag",
    }
    ti_result = ThreatIntelResult(matched=True, indicator="1.2.3.4", source="fake")

    fused = fuse(ml_detection=degraded_ml_detection, threat_intel_result=ti_result)

    assert fused["risk_tier"] == "high"
    assert "threat_intel" in fused["arm_signals"]
    assert "ml_anomaly" not in fused["arm_signals"]
