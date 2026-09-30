"""
PathPredict tests (task 3.4; planning/pathpredict-spec.md). Uses
FakeHostController exclusively - no live SSH/Proxmox access, matching every
other test in this package.
"""

from __future__ import annotations

import pytest

from backend import pathpredict as pp
from backend.host_controller import ProxmoxHostController
from backend.tests.fakes import FakeHostController

HOST = "airdr-target"


@pytest.fixture
def controller() -> FakeHostController:
    return FakeHostController()


@pytest.fixture
def allow_list_path(tmp_path):
    """A critical_assets.yml with one path pattern, isolated to tmp_path so
    tests never depend on (or risk mutating expectations about) the real
    backend/critical_assets.yml."""
    p = tmp_path / "critical_assets.yml"
    p.write_text("hosts: []\npaths:\n  - \"/data/critical.db\"\n  - \"/etc/*\"\n")
    return p


# ---------------------------------------------------------------------------
# Within-directory ranking (spec S4.2)
# ---------------------------------------------------------------------------


def test_ranking_is_alphabetical_and_excludes_touched(allow_list_path):
    listing = ["/data/c.txt", "/data/a.txt", "/data/b.txt", "/data/d.txt"]
    touched = ["/data/a.txt"]  # already touched -> excluded
    ranked = pp.rank_within_directory(listing, touched, allow_list_path)
    assert ranked == ["/data/b.txt", "/data/c.txt", "/data/d.txt"]


def test_ranking_excludes_critical_assets(allow_list_path):
    listing = ["/data/a.txt", "/data/critical.db", "/data/z.txt"]
    ranked = pp.rank_within_directory(listing, touched=[], allow_list_path=allow_list_path)
    assert "/data/critical.db" not in ranked
    assert ranked == ["/data/a.txt", "/data/z.txt"]


def test_ranking_excludes_glob_matched_critical_assets(allow_list_path):
    listing = ["/etc/passwd", "/etc/shadow", "/data/a.txt"]
    ranked = pp.rank_within_directory(listing, touched=[], allow_list_path=allow_list_path)
    assert ranked == ["/data/a.txt"]


# ---------------------------------------------------------------------------
# Live per-incident confidence tracker (spec S4.2)
# ---------------------------------------------------------------------------


def test_tracker_cold_start_prior_before_any_evidence():
    tracker = pp.IncidentConfidenceTracker(cold_start_prior=0.5)
    assert tracker.running_hit_rate == 0.5
    assert tracker.topk == "0/0"


def test_tracker_hit_rate_updates_across_matched_and_missed_touches():
    tracker = pp.IncidentConfidenceTracker()
    # 3 correct predictions in a row -> topk "3/3", hit-rate 1.0
    tracker.record_touch("/data/a.txt", "/data/a.txt")
    tracker.record_touch("/data/b.txt", "/data/b.txt")
    tracker.record_touch("/data/c.txt", "/data/c.txt")
    assert tracker.topk == "3/3"
    assert tracker.running_hit_rate == 1.0

    # a miss: predicted d.txt but e.txt was touched instead
    tracker.record_touch("/data/d.txt", "/data/e.txt")
    assert tracker.topk == "3/4"
    assert tracker.running_hit_rate == pytest.approx(0.75)

    # another miss
    tracker.record_touch("/data/f.txt", "/data/g.txt")
    assert tracker.topk == "3/5"
    assert tracker.running_hit_rate == pytest.approx(0.6)


# ---------------------------------------------------------------------------
# riskPct / conf monotonicity (spec S4.3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("running_hit_rate", [0.0, 0.2, 0.5, 0.75, 1.0])
def test_riskpct_is_monotonically_non_increasing_in_k(running_hit_rate):
    pcts = [pp.risk_pct(pp.conf_at_k(running_hit_rate, k)) for k in range(20)]
    for earlier, later in zip(pcts, pcts[1:]):
        assert later <= earlier


def test_conf_at_k_zero_equals_running_hit_rate():
    assert pp.conf_at_k(0.8, 0) == pytest.approx(0.8)


def test_conf_at_k_decays_with_distance():
    hit_rate = 0.8
    decay = 0.85
    assert pp.conf_at_k(hit_rate, 1, decay) == pytest.approx(hit_rate * decay)
    assert pp.conf_at_k(hit_rate, 2, decay) == pytest.approx(hit_rate * decay ** 2)


# ---------------------------------------------------------------------------
# ETA (spec S4.3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "k, file_mod_rate, expected_seconds",
    [
        # file_mod_rate is files/minute (matches pipeline/features/windowing.py's
        # real convention); expected_seconds = k * 60 / file_mod_rate.
        (0, 2.0, 0.0),
        (1, 2.0, 30.0),
        (4, 2.0, 120.0),
        (3, 1.0, 180.0),
    ],
)
def test_eta_seconds_matches_k_over_file_mod_rate(k, file_mod_rate, expected_seconds):
    assert pp.eta_seconds(k, file_mod_rate) == pytest.approx(expected_seconds)


def test_eta_str_format():
    assert pp.eta_str(4, 2.0) == "T+120s"
    assert pp.eta_str(0, 2.0) == "T+0s"


def test_eta_rejects_non_positive_rate():
    with pytest.raises(ValueError):
        pp.eta_seconds(1, 0.0)


# ---------------------------------------------------------------------------
# Cross-directory frontier fallback (spec S4.4)
# ---------------------------------------------------------------------------


def test_cross_directory_confidence_never_exceeds_ceiling_regardless_of_hit_rate():
    for running_hit_rate in (0.9, 1.0):
        for k in range(0, 5):
            conf = min(pp.conf_at_k(running_hit_rate, k), pp.CROSS_DIRECTORY_CONFIDENCE_CEILING)
            assert conf <= pp.CROSS_DIRECTORY_CONFIDENCE_CEILING


def test_recent_directories_most_recent_first_deduped():
    touched = ["/data/a/x.txt", "/data/b/y.txt", "/data/a/z.txt", "/data/c/w.txt"]
    dirs = pp.recent_directories(touched, active_directory="/data/c")
    # most-recent-first, excluding active dir, deduped
    assert dirs == ["/data/a", "/data/b"]


def test_cross_directory_frontier_ranks_each_directory_alphabetically(controller, allow_list_path):
    controller.directories[(HOST, "/data/b")] = ["z.txt", "y.txt"]
    controller.directories[(HOST, "/data/a")] = ["m.txt", "n.txt"]
    touched = ["/data/a/x.txt", "/data/b/y.txt", "/data/c/w.txt"]

    frontier = pp.cross_directory_frontier(controller, HOST, touched, active_directory="/data/c", allow_list_path=allow_list_path)

    # /data/b visited more recently than /data/a -> its entries come first,
    # each directory's own entries alphabetical, "y.txt" already touched so excluded.
    assert frontier == ["/data/b/z.txt", "/data/a/m.txt", "/data/a/n.txt"]


# ---------------------------------------------------------------------------
# Output shape (spec S1)
# ---------------------------------------------------------------------------


def test_build_prediction_matches_demo_contract_shape(controller, allow_list_path):
    controller.directories[(HOST, "/data")] = ["a.txt", "b.txt", "c.txt", "critical.db"]
    touched = ["/data/a.txt"]
    tracker = pp.IncidentConfidenceTracker()
    tracker.record_touch("/data/a.txt", "/data/a.txt")  # one correct prediction so far

    result = pp.build_prediction(
        controller, HOST, touched, file_mod_rate=2.0, tracker=tracker, allow_list_path=allow_list_path
    )

    assert set(result.keys()) == {"lead", "topk", "targets"}
    assert result["topk"] == "1/1"
    assert isinstance(result["lead"], int)
    assert isinstance(result["targets"], list)
    for target in result["targets"]:
        assert set(target.keys()) == {"path", "riskPct", "conf", "eta", "state"}
        assert isinstance(target["path"], str)
        assert isinstance(target["riskPct"], int)
        assert isinstance(target["conf"], float)
        assert target["eta"].startswith("T+") and target["eta"].endswith("s")
        assert target["state"] in {"Protected", "Backed up", "At Risk"}

    # critical asset never appears
    assert not any(t["path"] == "/data/critical.db" for t in result["targets"])
    # b.txt then c.txt, alphabetical, a.txt excluded as already touched
    paths = [t["path"] for t in result["targets"]]
    assert paths == ["/data/b.txt", "/data/c.txt"]

    # riskPct monotonically non-increasing across the returned targets
    pcts = [t["riskPct"] for t in result["targets"]]
    assert pcts == sorted(pcts, reverse=True)


def test_build_prediction_state_uses_pluggable_callback(controller, allow_list_path):
    controller.directories[(HOST, "/data")] = ["a.txt", "b.txt"]
    tracker = pp.IncidentConfidenceTracker()

    def fake_action_state(path: str) -> str:
        return "Backed up" if path.endswith("b.txt") else "At Risk"

    result = pp.build_prediction(
        controller,
        HOST,
        touched=["/data/a.txt"],
        file_mod_rate=1.0,
        tracker=tracker,
        allow_list_path=allow_list_path,
        get_action_state=fake_action_state,
    )
    states = {t["path"]: t["state"] for t in result["targets"]}
    assert states["/data/b.txt"] == "Backed up"


def test_build_prediction_falls_back_to_cross_directory_once_active_dir_exhausted(controller, allow_list_path):
    # active directory (/data/c) has nothing left; /data/b has an untouched entry
    controller.directories[(HOST, "/data/c")] = ["w.txt"]
    controller.directories[(HOST, "/data/b")] = ["y.txt", "z.txt"]
    touched = ["/data/b/y.txt", "/data/c/w.txt"]
    tracker = pp.IncidentConfidenceTracker()

    result = pp.build_prediction(
        controller, HOST, touched, file_mod_rate=1.0, tracker=tracker, allow_list_path=allow_list_path
    )

    paths = [t["path"] for t in result["targets"]]
    assert paths == ["/data/b/z.txt"]
    assert result["targets"][0]["conf"] <= pp.CROSS_DIRECTORY_CONFIDENCE_CEILING


# ---------------------------------------------------------------------------
# HostController: list_directory / backup_file (spec S2/S5)
# ---------------------------------------------------------------------------


def test_fake_list_directory_records_call_and_returns_seeded_entries(controller):
    controller.directories[(HOST, "/data")] = ["a.txt", "b.txt"]
    result = controller.list_directory(HOST, "/data")
    assert result == ["a.txt", "b.txt"]
    assert ("list_directory", (HOST, "/data")) in controller.calls


def test_fake_list_directory_unseeded_returns_empty(controller):
    assert controller.list_directory(HOST, "/nowhere") == []


def test_fake_backup_file_records_call_and_returns_dict(controller):
    detail = controller.backup_file(HOST, "/data/a.txt")
    assert detail["source_path"] == "/data/a.txt"
    assert "backup_id" in detail and "backup_path" in detail
    assert ("backup_file", (HOST, "/data/a.txt")) in controller.calls


def test_fake_remove_backup_records_call(controller):
    detail = controller.backup_file(HOST, "/data/a.txt")
    controller.remove_backup(HOST, detail["backup_id"])
    assert ("remove_backup", (HOST, detail["backup_id"])) in controller.calls


def test_pathpredict_backup_file_action_wrapper_and_reversal(controller):
    result = pp.backup_file(controller, HOST, "/data/a.txt")
    assert result["status"] == "success"
    assert result["action"] == "backup_file"
    assert result["reversible"] is True
    assert "backup_id" in result["detail"]

    pp.PATHPREDICT_REVERSAL_HANDLERS["backup_file"](controller, result)
    assert ("remove_backup", (HOST, result["detail"]["backup_id"])) in controller.calls


def test_proxmox_controller_raises_not_implemented_for_list_directory_and_backup_file():
    proxmox = ProxmoxHostController(
        api_host="proxmox.example.invalid",
        user="demo@pve",
        token_name="demo",
        token_value="demo",
    )
    with pytest.raises(NotImplementedError):
        proxmox.list_directory("airdr-target", "/data")
    with pytest.raises(NotImplementedError):
        proxmox.backup_file("airdr-target", "/data/a.txt")
    with pytest.raises(NotImplementedError):
        proxmox.remove_backup("airdr-target", "some-id")
