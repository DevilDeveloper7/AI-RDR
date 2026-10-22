"""
Network-layer detection signal tests (task 2.7; planning/task-breakdown.md's
§2.7 section). Phase A covers the NetworkSignalSource/NetworkSignalResult
ABC contract, NullNetworkSignalSource's safe no-op default,
FakeNetworkSignalSource's recording behavior, and fuse()'s corroboration
rule. Phase B covers ZeekNetworkSignalSource's real conn.log parsing.
Phase C (below) covers OpenSearchNetworkSignalSource - this project's real
LIVE DEFAULT, since IRDP runs on airdr-detect while Zeek runs on
airdr-target (ZeekNetworkSignalSource's local-file read can never see the
real log across that host boundary) - against mocked `requests` responses,
no live OpenSearch, matching test_threat_intel.py's own established
OpenSearchThreatIntelCache test pattern exactly. Lateral-movement is
deliberately not implemented anywhere (see ZeekNetworkSignalSource's own
docstring: it needs a second real target host to ever validate against).

Covers overall: fuse()'s new one-step-escalation corroboration rule
(network alone never escalates; network + one other signal escalates by
exactly one tier, capped at critical), and - the important guarantee - that
every existing fuse() call site/test keeps producing byte-for-byte identical
output when network_signal_result is omitted (the default, None).
"""

from unittest.mock import MagicMock, patch

import requests

from pipeline.training.model import DEFAULT_THRESHOLD

from backend.risk_fusion import (
    NetworkSignalResult,
    NullNetworkSignalSource,
    OpenSearchNetworkSignalSource,
    ThreatIntelResult,
    ZeekNetworkSignalSource,
    _detect_beaconing,
    _detect_exfil_volume,
    _network_signal_result_from_conns,
    fuse,
)
from backend.tests.fakes import FakeNetworkSignalSource


def _ml(anomaly_score=None, host_id="airdr-target", process_id=42):
    detection = {"host_id": host_id, "process_id": process_id}
    if anomaly_score is not None:
        detection["anomaly_score"] = anomaly_score
    return detection


NO_TI_MATCH = ThreatIntelResult(matched=False, source="fake")
TI_MATCH = ThreatIntelResult(matched=True, indicator="1.2.3.4", source="fake")

NO_NET_MATCH = NetworkSignalResult(matched=False, source="fake")
NET_MATCH = NetworkSignalResult(
    matched=True,
    indicator="203.0.113.7",
    source="fake",
    raw={"beaconing_detected": True, "exfil_volume_anomaly": False, "lateral_movement_detected": False},
)


# ---------------------------------------------------------------------------
# ABC contract
# ---------------------------------------------------------------------------


def test_null_source_always_returns_unmatched():
    source = NullNetworkSignalSource()
    result = source.check("airdr-target")
    assert result.matched is False
    assert result.indicator is None


def test_fake_source_records_calls_and_returns_seeded_result():
    fake = FakeNetworkSignalSource(result=NET_MATCH)
    result = fake.check("airdr-target")
    assert result is NET_MATCH
    assert fake.calls == ["airdr-target"]


def test_fake_source_defaults_to_unmatched():
    fake = FakeNetworkSignalSource()
    result = fake.check("airdr-target")
    assert result.matched is False


# ---------------------------------------------------------------------------
# Phase B - ZeekNetworkSignalSource's real conn.log parsing and the two
# implemented heuristics. tmp_path stands in for the real /opt/zeek/logs/
# current directory - no live Zeek needed for these.
# ---------------------------------------------------------------------------

HOST_IP = "10.20.0.64"  # airdr-target, matches DEFAULT_HOST_IP_MAP
PEER_IP = "10.20.0.62"  # airdr-siem, a known-good peer
EXTERNAL_IP = "203.0.113.50"


def _write_conn_log(tmp_path, rows):
    import json

    log_dir = tmp_path / "current"
    log_dir.mkdir(exist_ok=True)
    with open(log_dir / "conn.log", "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")
    return str(log_dir)


def _conn(ts, orig_h=HOST_IP, resp_h=EXTERNAL_IP, orig_bytes=0):
    return {"ts": ts, "id.orig_h": orig_h, "id.resp_h": resp_h, "orig_bytes": orig_bytes}


def test_zeek_source_clean_when_log_file_does_not_exist_yet():
    source = ZeekNetworkSignalSource(zeek_log_dir="/nonexistent/path", now=1000.0)
    result = source.check("airdr-target")
    assert result.matched is False
    assert result.raw is None


def test_zeek_source_unmapped_host_id_is_clean_not_an_error():
    source = ZeekNetworkSignalSource(zeek_log_dir="/nonexistent/path", now=1000.0)
    result = source.check("some-host-not-in-host-ip-map")
    assert result.matched is False


def test_zeek_source_flags_low_jitter_beaconing_to_external_dest(tmp_path):
    # Exactly every 60s, zero jitter - a textbook beacon.
    rows = [_conn(ts=t) for t in (0.0, 60.0, 120.0, 180.0, 240.0)]
    log_dir = _write_conn_log(tmp_path, rows)
    source = ZeekNetworkSignalSource(zeek_log_dir=log_dir, now=1000.0)

    result = source.check("airdr-target")

    assert result.matched is True
    assert result.indicator == EXTERNAL_IP
    assert result.raw["beaconing_detected"] is True
    assert result.raw["exfil_volume_anomaly"] is False
    assert result.raw["lateral_movement_detected"] is False


def test_zeek_source_ignores_known_good_peer_traffic(tmp_path):
    rows = [_conn(ts=t, resp_h=PEER_IP) for t in (0.0, 60.0, 120.0, 180.0, 240.0)]
    log_dir = _write_conn_log(tmp_path, rows)
    source = ZeekNetworkSignalSource(zeek_log_dir=log_dir, now=1000.0)

    result = source.check("airdr-target")

    assert result.matched is False


def test_zeek_source_does_not_flag_irregular_connection_timing_as_beaconing(tmp_path):
    # Same destination, same count, but wildly irregular spacing - a real
    # user/process talking to one external site now and then, not a beacon.
    rows = [_conn(ts=t) for t in (0.0, 5.0, 230.0, 231.0, 900.0)]
    log_dir = _write_conn_log(tmp_path, rows)
    source = ZeekNetworkSignalSource(zeek_log_dir=log_dir, now=1000.0)

    result = source.check("airdr-target")

    assert result.matched is False


def test_zeek_source_requires_a_minimum_connection_count_before_judging_jitter(tmp_path):
    # Only 2 connections (1 interval) - mathematically "zero jitter" but
    # meaningless with this little data; must not flag.
    rows = [_conn(ts=t) for t in (0.0, 60.0)]
    log_dir = _write_conn_log(tmp_path, rows)
    source = ZeekNetworkSignalSource(zeek_log_dir=log_dir, now=1000.0)

    result = source.check("airdr-target")

    assert result.matched is False


def test_zeek_source_flags_exfil_volume_spike_against_a_real_baseline(tmp_path):
    now = 10000.0
    rows = []
    # Baseline window (now - 3900s to now - 300s): a steady, low trickle.
    baseline_start = now - 300.0 - 3600.0
    for i in range(10):
        rows.append(_conn(ts=baseline_start + i * 300, resp_h=EXTERNAL_IP, orig_bytes=1000))
    # Recent window (last 300s): a real spike, far above baseline rate.
    rows.append(_conn(ts=now - 10.0, resp_h=EXTERNAL_IP, orig_bytes=5_000_000))

    log_dir = _write_conn_log(tmp_path, rows)
    source = ZeekNetworkSignalSource(zeek_log_dir=log_dir, now=now)

    result = source.check("airdr-target")

    assert result.matched is True
    assert result.raw["exfil_volume_anomaly"] is True
    assert result.raw["beaconing_detected"] is False


def test_zeek_source_does_not_flag_exfil_with_no_real_baseline_yet():
    # Only recent-window traffic exists (e.g. a freshly-installed Zeek) -
    # "anomalous against a baseline that doesn't exist" isn't a meaningful
    # claim, must not flag even with substantial recent bytes.
    now = 1000.0
    rows = [_conn(ts=now - 10.0, orig_bytes=50_000_000)]
    # Exercises the shared module-level heuristic function directly - the
    # same one both ZeekNetworkSignalSource and OpenSearchNetworkSignalSource
    # call from their own check().
    assert _detect_exfil_volume(rows, HOST_IP, now, 5.0) is False


def test_zeek_source_does_not_flag_proportionally_steady_traffic_as_exfil(tmp_path):
    now = 10000.0
    rows = []
    baseline_start = now - 300.0 - 3600.0
    for i in range(10):
        rows.append(_conn(ts=baseline_start + i * 300, orig_bytes=1000))
    # Recent window traffic at roughly the SAME per-second rate as baseline,
    # not a spike.
    rows.append(_conn(ts=now - 10.0, orig_bytes=1000))
    log_dir = _write_conn_log(tmp_path, rows)
    source = ZeekNetworkSignalSource(zeek_log_dir=log_dir, now=now)

    result = source.check("airdr-target")

    assert result.matched is False


# ---------------------------------------------------------------------------
# Backward compatibility - the strict guarantee fuse()'s docstring makes
# ---------------------------------------------------------------------------


def test_omitting_network_signal_result_is_byte_for_byte_identical_to_pre_2_7():
    without_param = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, honey_file_triggered=False)
    with_explicit_none = fuse(
        _ml(anomaly_score=0.10), NO_TI_MATCH, honey_file_triggered=False, network_signal_result=None
    )
    assert without_param == with_explicit_none
    assert len(without_param["dashboard_signals"]) == 3
    assert without_param["fusion_line"] == "ML anomaly score of 0.10; no threat-intel match -> risk_tier: low."


def test_existing_four_row_table_unaffected_when_network_omitted():
    assert fuse(_ml(anomaly_score=0.10), NO_TI_MATCH)["risk_tier"] == "low"
    assert fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_TI_MATCH)["risk_tier"] == "medium"
    assert fuse(_ml(anomaly_score=0.10), TI_MATCH)["risk_tier"] == "high"
    assert fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), TI_MATCH)["risk_tier"] == "critical"


# ---------------------------------------------------------------------------
# The new one-step-escalation rule (task 2.7's disclosed judgment call)
# ---------------------------------------------------------------------------


def test_network_match_alone_never_escalates_low():
    # No ML signal, no threat-intel match, network matches - "a bare
    # beaconing heuristic alone should not auto-escalate" (§2.7), verified
    # directly: stays low, not bumped to medium.
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, network_signal_result=NET_MATCH)
    assert fused["risk_tier"] == "low"
    assert fused["arm_signals"] == ["network_signal"]


def test_network_match_with_no_signal_at_all_still_stays_low():
    fused = fuse(_ml(anomaly_score=None), NO_TI_MATCH, network_signal_result=NET_MATCH)
    assert fused["risk_tier"] == "low"


def test_network_match_plus_ml_escalates_medium_to_high():
    fused = fuse(
        _ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_TI_MATCH, network_signal_result=NET_MATCH
    )
    assert fused["risk_tier"] == "high"
    assert fused["arm_signals"] == ["ml_anomaly", "network_signal"]


def test_network_match_plus_threat_intel_escalates_high_to_critical():
    fused = fuse(_ml(anomaly_score=0.10), TI_MATCH, network_signal_result=NET_MATCH)
    assert fused["risk_tier"] == "critical"
    assert fused["arm_signals"] == ["threat_intel", "network_signal"]


def test_network_match_at_already_critical_stays_critical():
    # ML + threat-intel already produce critical - network has nowhere
    # higher to escalate to; ceiling, not a no-op bug.
    fused = fuse(
        _ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), TI_MATCH, network_signal_result=NET_MATCH
    )
    assert fused["risk_tier"] == "critical"
    assert fused["arm_signals"] == ["ml_anomaly", "threat_intel", "network_signal"]


def test_network_signal_result_none_explicit_vs_no_match_both_behave_as_no_network_signal():
    # NetworkSignalResult(matched=False) is NOT the same code path as
    # omitting the param entirely (the latter keeps the 3-slot dashboard
    # shape; the former adds a 4th "no network anomaly" slot) - but the
    # risk_tier decision itself must be identical either way, since a
    # non-matching network result can never participate in escalation.
    tier_with_explicit_no_match = fuse(
        _ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_TI_MATCH, network_signal_result=NO_NET_MATCH
    )["risk_tier"]
    tier_without_param = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_TI_MATCH)["risk_tier"]
    assert tier_with_explicit_no_match == tier_without_param == "medium"


# ---------------------------------------------------------------------------
# dashboard_signals / fusion_line - the 4th slot only appears when a caller
# actually passes a network_signal_result (even a non-matching one)
# ---------------------------------------------------------------------------


def test_fourth_dashboard_slot_appears_only_when_network_param_passed():
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, network_signal_result=NO_NET_MATCH)
    assert len(fused["dashboard_signals"]) == 4
    network_slot = fused["dashboard_signals"][3]
    assert network_slot["label"] == "Network"
    assert network_slot["v"] == 0.0
    assert "no network-layer anomaly" in network_slot["note"]


def test_fourth_dashboard_slot_reflects_a_real_match():
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, network_signal_result=NET_MATCH)
    network_slot = fused["dashboard_signals"][3]
    assert network_slot["v"] == 1.0
    assert "203.0.113.7" in network_slot["note"]


def test_fusion_line_includes_network_clause_only_when_param_passed():
    without = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH)["fusion_line"]
    with_param = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, network_signal_result=NET_MATCH)["fusion_line"]
    assert "network" not in without.lower()
    assert "203.0.113.7" in with_param


def test_arm_payload_indicator_field_stays_threat_intel_only_not_overloaded():
    # Disclosed design choice (see fuse()'s own comment): the flat
    # `indicator` field used by ARM's payload never carries the network
    # indicator, even when network matched and threat-intel didn't - it
    # stays None rather than being overloaded with a different IOC kind.
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, network_signal_result=NET_MATCH)
    assert fused["indicator"] is None


# ---------------------------------------------------------------------------
# Phase C - OpenSearchNetworkSignalSource, this project's real live default.
# Mocked `requests` responses only, mirroring test_threat_intel.py's own
# OpenSearchThreatIntelCache test pattern exactly - no live OpenSearch.
# ---------------------------------------------------------------------------


def _search_response(status_code=200, hits=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.raise_for_status.side_effect = requests.HTTPError() if status_code >= 400 else None
    if hits is not None:
        resp.json.return_value = {"hits": {"hits": [{"_source": h} for h in hits]}}
    return resp


def _shipped_doc(ts, orig_h=HOST_IP, resp_h=EXTERNAL_IP, orig_bytes=0):
    # The shipper's real on-the-wire shape: underscore field names, a
    # host_id tag - never the raw dotted Zeek key names.
    return {"ts": ts, "host_id": "airdr-target", "id_orig_h": orig_h, "id_resp_h": resp_h, "orig_bytes": orig_bytes}


def test_opensearch_network_source_translates_underscore_fields_and_flags_beaconing():
    hits = [_shipped_doc(ts=t) for t in (0.0, 60.0, 120.0, 180.0, 240.0)]
    with patch("requests.Session.post", return_value=_search_response(hits=hits)):
        source = OpenSearchNetworkSignalSource(host="opensearch.example", username="u", password="p", now=1000.0)
        result = source.check("airdr-target")

    assert result.matched is True
    assert result.indicator == EXTERNAL_IP
    assert result.source == "zeek-opensearch"


def test_opensearch_network_source_query_filters_by_host_id_and_time_range():
    with patch("requests.Session.post", return_value=_search_response(hits=[])) as mock_post:
        source = OpenSearchNetworkSignalSource(host="opensearch.example", username="u", password="p", now=1000.0)
        source.check("airdr-target")

    mock_post.assert_called_once()
    query = mock_post.call_args.kwargs["json"]
    filters = query["query"]["bool"]["filter"]
    assert {"term": {"host_id": "airdr-target"}} in filters
    range_filter = next(f["range"]["ts"] for f in filters if "range" in f)
    assert range_filter["lte"] == 1000.0
    assert range_filter["gte"] == 1000.0 - (300.0 + 3600.0)


def test_opensearch_network_source_unmapped_host_id_never_queries():
    with patch("requests.Session.post") as mock_post:
        source = OpenSearchNetworkSignalSource(host="opensearch.example", username="u", password="p")
        result = source.check("some-host-not-in-host-ip-map")

    assert result.matched is False
    mock_post.assert_not_called()


def test_opensearch_network_source_returns_clean_on_connection_error():
    with patch("requests.Session.post", side_effect=requests.exceptions.ConnectionError()):
        source = OpenSearchNetworkSignalSource(host="opensearch.example", username="u", password="p", now=1000.0)
        result = source.check("airdr-target")

    assert result.matched is False


def test_opensearch_network_source_returns_clean_on_timeout():
    with patch("requests.Session.post", side_effect=requests.exceptions.Timeout()):
        source = OpenSearchNetworkSignalSource(host="opensearch.example", username="u", password="p", now=1000.0)
        result = source.check("airdr-target")

    assert result.matched is False


def test_opensearch_network_source_returns_clean_on_500_without_raising():
    with patch("requests.Session.post", return_value=_search_response(status_code=500)):
        source = OpenSearchNetworkSignalSource(host="opensearch.example", username="u", password="p", now=1000.0)
        # Must not raise - the exact bug class OpenSearchActionStore's own
        # incident already fixed project-wide; no raise_for_status() here.
        result = source.check("airdr-target")

    assert result.matched is False


def test_opensearch_network_source_returns_clean_on_unparseable_body():
    resp = _search_response(status_code=200)
    resp.json.side_effect = ValueError("not json")
    with patch("requests.Session.post", return_value=resp):
        source = OpenSearchNetworkSignalSource(host="opensearch.example", username="u", password="p", now=1000.0)
        result = source.check("airdr-target")

    assert result.matched is False


def test_opensearch_network_source_flags_exfil_volume_spike():
    now = 10000.0
    baseline_start = now - 300.0 - 3600.0
    hits = [_shipped_doc(ts=baseline_start + i * 300, orig_bytes=1000) for i in range(10)]
    hits.append(_shipped_doc(ts=now - 10.0, orig_bytes=5_000_000))
    with patch("requests.Session.post", return_value=_search_response(hits=hits)):
        source = OpenSearchNetworkSignalSource(host="opensearch.example", username="u", password="p", now=now)
        result = source.check("airdr-target")

    assert result.matched is True
    assert result.raw["exfil_volume_anomaly"] is True


# ---------------------------------------------------------------------------
# Real ransomware network traffic (task 2.7's own "tune empirically, don't
# guess once and leave it" open question) - real conn.log files, produced
# by running `zeek -r <pcap> local` (the exact binary/config deployed live
# on airdr-target) against real ransomware pcaps from Berrueta et al.'s
# open repository (CC BY 4.0) - not synthetic fixtures. See
# backend/tests/fixtures/ransomware_conn_logs/README.md for the real
# analysis this is drawn from, and planning/network-exfiltration-datasets-
# research.md for the full research behind the dataset choice.
# ---------------------------------------------------------------------------

import os

_FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "ransomware_conn_logs")


def _load_real_conn_log(family: str):
    import json as _json

    rows = []
    with open(os.path.join(_FIXTURES_DIR, f"{family}.conn.log")) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(_json.loads(line))
    return rows


def test_real_locky_traffic_triggers_exfil_volume_detection():
    """A genuine positive against REAL ransomware traffic, not a synthetic
    fixture: Locky's real capture (697.6s, the only one of the 7 real
    samples checked long enough to have a real baseline period) shows a
    real ~6.25x outbound byte-rate spike as it encrypts the shared SMB
    server - _detect_exfil_volume() must fire on it, using the exact
    real timestamps/byte counts from the real conn.log, not a hand-tuned
    number."""
    rows = _load_real_conn_log("locky")
    host_ip = "10.10.0.4"  # the real infected host in this capture
    now = max(r["ts"] for r in rows)

    result = _network_signal_result_from_conns(
        rows,
        host_ip,
        now=now,
        known_good_peer_ips=frozenset(),
        beaconing_jitter_threshold=0.1,
        exfil_volume_baseline_multiplier=5.0,
        source="zeek",
    )

    assert result.matched is True
    assert result.raw["exfil_volume_anomaly"] is True


def test_real_locky_traffic_honest_caveat_volume_is_local_not_external():
    """Disclosed honestly, not hidden: the real spike detected above is
    >99.9% local SMB traffic (the ransomware encrypting the shared file
    server), not external data exfiltration - this dataset's own scenario
    (encrypt a shared SMB server) genuinely contains no meaningful
    external-exfiltration traffic in any of the 7 real samples checked.
    This is a real property of what the dataset captures, not a gap in
    the heuristic - _detect_exfil_volume() was always designed (per
    task-breakdown.md S2.7) to catch outbound volume anomalies in
    general, encryption-driven or not, not external exfiltration only."""
    rows = _load_real_conn_log("locky")
    host_ip = "10.10.0.4"

    import ipaddress

    def is_private(ip):
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return True

    def sent_bytes(r):
        return r.get("orig_bytes") or r.get("orig_ip_bytes") or 0

    local_bytes = sum(
        sent_bytes(r) for r in rows if r.get("id.orig_h") == host_ip and is_private(r.get("id.resp_h", ""))
    )
    external_bytes = sum(
        sent_bytes(r) for r in rows if r.get("id.orig_h") == host_ip and not is_private(r.get("id.resp_h", ""))
    )

    assert local_bytes > 400_000_000  # real: ~435MB of real local SMB encryption traffic
    assert external_bytes < 100_000  # real: ~37KB - negligible, not a real exfil signal


def test_real_ransomware_traffic_does_not_false_positive_on_short_captures():
    """The 6 shorter real captures (16.7s-204.4s) must NOT flag exfil-volume
    - there's no real baseline period within such a short capture for
    "anomalous against a baseline" to be a meaningful claim, and
    _detect_exfil_volume()'s own "no real baseline yet -> never flag"
    design (see its docstring) must hold on real data, not just the
    synthetic fixtures above."""
    for family in ("wannacry", "cryptomix", "gandcrab", "ryuk", "sodinokibi", "maze"):
        rows = _load_real_conn_log(family)
        host_ip = "10.10.0.4"
        now = max(r["ts"] for r in rows)

        result = _network_signal_result_from_conns(
            rows,
            host_ip,
            now=now,
            known_good_peer_ips=frozenset(),
            beaconing_jitter_threshold=0.1,
            exfil_volume_baseline_multiplier=5.0,
            source="zeek",
        )

        assert result.matched is False, f"{family} unexpectedly flagged - investigate before trusting this result"


def test_real_locky_c2_pattern_documents_a_disclosed_beaconing_limitation():
    """Real, found-via-real-data limitation, disclosed not hidden (see
    fixtures/ransomware_conn_logs/README.md for the full writeup): Locky's
    real C2 traffic to 185.129.148.19/194.67.210.183 is periodic CLUSTERS
    of 2-3 rapid connections roughly every 55-60s, not individually-
    periodic single connections. _detect_beaconing()'s current jitter
    check (coefficient of variation over raw per-connection deltas) does
    NOT recognize this as beaconing today - this test documents that
    CURRENT behavior as a regression anchor and a signpost for a future
    improvement (group connections within a short window into one
    "event" before measuring periodicity between events), not as a
    design goal to preserve forever."""
    rows = _load_real_conn_log("locky")
    host_ip = "10.10.0.4"

    result = _detect_beaconing(rows, host_ip, frozenset(), 0.1)

    assert result is None  # current, real, disclosed-as-a-limitation behavior
