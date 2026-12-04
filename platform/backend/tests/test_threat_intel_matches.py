from backend.risk_fusion import ThreatIntelResult, threat_intel_summary
from backend.threat_intel_matches import abusech_links, threat_intel_matches

LOCKBIT = "4dc06ecee904b9165fa699b026045c1b6408cc7061df3d2a7bc2b7b4f0879f4d"

# Shape of M4's /enrich answer for a real abuse.ch hit (m4_threat_intel
# providers/abusech.py) as kept by M4ThreatIntelClient.raw.
REAL_RAW = {
    "lookup_status": "ok", "verdict": "malicious", "score": 100, "sources": ["abusech"],
    "tags": ["LockBit", "elf"], "cached": False, "type": "hash", "value": LOCKBIT,
    "enriched_at": "2026-12-03T12:01:19+00:00",
    "details": [
        {"provider": "abusech", "status": "hit", "score": 100, "tags": ["LockBit", "elf"], "error": None,
         "details": {"hit_services": ["malwarebazaar"], "services": {
             "malwarebazaar": {"status": "hit", "score": 100, "tags": ["LockBit"], "signature": "LockBit",
                                "file_type": "elf", "first_seen": "2022-07-13 10:31:42"},
             "threatfox": {"status": "miss"}}}},
        {"provider": "otx", "status": "miss", "score": 0, "tags": [], "details": {}, "error": "no key"},
    ],
}

MOCK_RAW = {
    "lookup_status": "ok", "verdict": "malicious", "score": 95, "sources": ["mock_abusech"],
    "tags": ["MOCK-DATA"], "type": "hash", "value": LOCKBIT,
    "details": [{"provider": "mock_abusech", "status": "hit", "score": 95, "tags": ["MOCK-DATA"],
                 "details": {"note": "mock provider"}}],
}


def test_summary_keeps_abusech_fields_and_drops_unmatched():
    s = threat_intel_summary(ThreatIntelResult(matched=True, indicator=LOCKBIT, source="m4", raw=REAL_RAW))
    assert s["indicator"] == LOCKBIT and s["indicator_type"] == "hash" and s["verdict"] == "malicious"
    mb = s["providers"][0]["services"]["malwarebazaar"]
    assert mb == {"status": "hit", "signature": "LockBit", "file_type": "elf", "first_seen": "2022-07-13 10:31:42"}
    assert s["providers"][1]["error"] == "no key"
    assert threat_intel_summary(ThreatIntelResult(matched=False, source="m4", raw=REAL_RAW)) is None


def test_links_for_sha256_and_ip():
    urls = [l["url"] for l in abusech_links(LOCKBIT, "hash")]
    assert f"https://bazaar.abuse.ch/sample/{LOCKBIT}/" in urls
    assert any(u.startswith("https://threatfox.abuse.ch/browse.php?search=ioc%3A") for u in urls)
    ip_urls = [l["url"] for l in abusech_links("203.0.113.9", "ip")]
    assert any("urlhaus.abuse.ch" in u for u in ip_urls)
    assert abusech_links(None, None) == []


def _alert(action_id, trigger, created="2026-12-03T12:01:20+00:00"):
    return {"action_id": action_id, "playbook_id": "PB-01", "playbook_name": "Ransomware Containment",
            "status": "pending_approval", "created_at": created, "host": "airdr-target", "trigger": trigger}


def test_matches_cover_new_and_old_alerts_honestly():
    mock_ti = threat_intel_summary(ThreatIntelResult(matched=True, indicator=LOCKBIT, source="m4", raw=MOCK_RAW))
    records = [
        # run 11 style: no recorded provider details, only the indicator
        _alert("140d0032c132d7ef", {"signals": ["ml_anomaly", "threat_intel"], "process_id": 4011,
                                     "indicator": LOCKBIT, "detection_id": "5fe474acc69c415bab3c9a328f4e6fb9",
                                     "source": "faust_stream"}),
        _alert("aaaa", {"signals": ["threat_intel"], "process_id": 4010, "threat_intel": mock_ti},
               created="2026-12-03T12:01:30+00:00"),
        _alert("bbbb", {"signals": ["ml_anomaly"], "process_id": 1}),  # not a TI alert
    ]
    rows = threat_intel_matches(records)
    assert [r["alert_id"] for r in rows] == ["aaaa", "140d0032c132d7ef"]
    old = rows[1]
    assert old["details_recorded"] is False and old["mock"] is None
    assert old["detection_id"] == "5fe474acc69c415bab3c9a328f4e6fb9"
    assert old["indicator_type"] == "hash"
    assert old["links"][0]["url"].endswith(f"/sample/{LOCKBIT}/")
    new = rows[0]
    assert new["details_recorded"] is True and new["mock"] is True
    assert new["sources"] == ["mock_abusech"]
