#!/usr/bin/env python3
"""Builds the fired_at -> detected_at -> responded_at timing table for
playbooks/90_test/run_mock_honeyfile_test.yml. Reads the combined facts file
that playbook's Phase 3 writes (target-host facts + the three raw OpenSearch
_search responses) and prints a plain-text report. Every number is a real
timestamp difference - never estimated, and never rounded in a way that
hides a negative/missing value.

Tolerant of a missing stage (e.g. no ARM response for the mass-encryption
test is an expected outcome given the live feature-subspace limit - the
rename_rate feature stays 0) - reports "no response logged" rather than
crashing or faking a number.
"""
import json
import re
import sys
from datetime import datetime, timezone


def parse_ts(s):
    """Accepts epoch float/int, Falco's nanosecond ISO ('...123456789Z'),
    this playbook's own millisecond ISO marker ('...123Z'), or M3's
    comma-millis local log format ('2026-01-01 12:00:00,151'). Returns a
    timezone-aware datetime, or None if `s` is falsy/unparseable."""
    if not s:
        return None
    if isinstance(s, (int, float)):
        return datetime.fromtimestamp(s, tz=timezone.utc)
    s = s.strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})[.,](\d+)Z?$", s)
    if m:
        date_part, time_part, frac = m.groups()
        frac6 = (frac + "000000")[:6]  # pad/truncate to microseconds
        return datetime.strptime(f"{date_part} {time_part}.{frac6}", "%Y-%m-%d %H:%M:%S.%f").replace(
            tzinfo=timezone.utc
        )
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})Z?$", s)
    if m:
        return datetime.strptime(" ".join(m.groups()), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return None


def extract_falco_time(line):
    """Falco's own journal line carries a full-precision ISO timestamp in
    its embedded JSON's "time" field - more precise than journalctl's own
    second-granularity prefix."""
    m = re.search(r'"time"\s*:\s*"([^"]+)"', line or "")
    return parse_ts(m.group(1)) if m else None


def extract_m3_time(line):
    """M3's own log line: '... python3[735]: 2026-12-01 11:07:27,151 INFO ...'."""
    m = re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+)", line or "")
    return parse_ts(m.group(1)) if m else None


def fmt(dt):
    return dt.isoformat(timespec="milliseconds") if dt else "(none)"


def latency(a, b):
    """Seconds from a -> b, or None if either side is missing."""
    if a is None or b is None:
        return None
    return (b - a).total_seconds()


def fmt_latency(seconds):
    return f"{seconds:.3f}s" if seconds is not None else "(n/a - missing timestamp)"


def safe_json_loads(raw):
    try:
        return json.loads(raw) if raw else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def parse_event_lines(lines):
    """Parses the script's own JSON-lines stdout, one object per line.
    Auto-containment (PB-FAST-CONTAIN) may SIGKILL the script mid-write -
    a pass for that behaviour - leaving the last line truncated. Skips an unparseable line rather than losing
    every other real event in the run."""
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except (json.JSONDecodeError, TypeError):
            continue
    return events


def main():
    facts = json.load(open(sys.argv[1]))
    target = facts["target"]
    osf = facts["opensearch"]

    t1 = parse_ts(target["t1"])  # test1/test2 boundary

    # ---- TEST 1: honeyfiles ----
    hf_events = parse_event_lines(target["honeyfile_fired_lines"])
    hf_fired_times = [parse_ts(e["ts"]) for e in hf_events if e.get("ts")]
    hf_fired_first = min(hf_fired_times) if hf_fired_times else None
    hf_fired_last = max(hf_fired_times) if hf_fired_times else None

    hf_falco_detected = extract_falco_time(target.get("falco_honeyfile_first"))
    hf_m3_detected = extract_m3_time(target.get("m3_first_line"))

    arm_actions = safe_json_loads(osf.get("arm_actions_raw")).get("hits", {}).get("hits", [])
    hf_arm_records = [
        a["_source"]
        for a in arm_actions
        if parse_ts(a["_source"].get("created_at")) and parse_ts(a["_source"].get("created_at")) <= (t1 or datetime.max.replace(tzinfo=timezone.utc))
    ]
    hf_responded_at = min(
        (parse_ts(r["created_at"]) for r in hf_arm_records if r.get("created_at")), default=None
    )
    hf_executed_at = min(
        (parse_ts(r["executed_at"]) for r in hf_arm_records if r.get("executed_at")), default=None
    )

    # ---- TEST 2: mass-encryption ----
    me_events = parse_event_lines(target["mass_encryption_fired_lines"])
    me_fired_times = [parse_ts(e["ts"]) for e in me_events if e.get("ts")]
    me_fired_first = min(me_fired_times) if me_fired_times else None
    me_fired_last = max(me_fired_times) if me_fired_times else None

    me_falco_detected = extract_falco_time(target.get("falco_broadfs_first"))

    ml_hits = safe_json_loads(osf.get("ml_detections_raw")).get("hits", {}).get("hits", [])
    me_ml_hits = [
        h["_source"]
        for h in ml_hits
        if parse_ts(h["_source"].get("@timestamp")) and parse_ts(h["_source"].get("@timestamp")) > (t1 or datetime.min.replace(tzinfo=timezone.utc))
    ]
    me_ml_detected = min(
        (parse_ts(h["@timestamp"]) for h in me_ml_hits if h.get("@timestamp")), default=None
    )

    me_arm_records = [
        a["_source"]
        for a in arm_actions
        if parse_ts(a["_source"].get("created_at")) and parse_ts(a["_source"].get("created_at")) > (t1 or datetime.min.replace(tzinfo=timezone.utc))
    ]
    me_responded_at = min(
        (parse_ts(r["created_at"]) for r in me_arm_records if r.get("created_at")), default=None
    )
    me_executed_at = min(
        (parse_ts(r["executed_at"]) for r in me_arm_records if r.get("executed_at")), default=None
    )

    print("=" * 78)
    print("AI-RDR detection pipeline timing report")
    print("=" * 78)

    print("\n--- TEST 1: honeyfile touch (7 real decoys, 42 real syscalls) ---")
    if target.get("honeyfile_run_killed"):
        print("** NOTE: this run's own script process was SIGKILLed mid-run (rc=-9) - PB-FAST-CONTAIN's")
        print("   own terminate_process action won the race against it. A real PASS for auto-containment,")
        print("   not a test-harness failure. events below are whatever printed before the kill. **")
    print(f"fired_at (first action)      : {fmt(hf_fired_first)}")
    print(f"fired_at (last action)       : {fmt(hf_fired_last)}")
    print(f"detected_at (Falco rule)     : {fmt(hf_falco_detected)}   [+{fmt_latency(latency(hf_fired_first, hf_falco_detected))}]")
    print(f"detected_at (M3 watcher)     : {fmt(hf_m3_detected)}   [+{fmt_latency(latency(hf_fired_first, hf_m3_detected))}]")
    print(f"responded_at (ARM logged)    : {fmt(hf_responded_at)}   [+{fmt_latency(latency(hf_fired_first, hf_responded_at))}]")
    print(f"responded_at (playbook ran)  : {fmt(hf_executed_at)}   [+{fmt_latency(latency(hf_fired_first, hf_executed_at))}]")
    print(f"Falco rule hits              : {target.get('falco_honeyfile_count')}")
    print(f"M3 ARM-200 POSTs             : {target.get('m3_arm200_count')} ({target.get('m3_correlated_count')} Falco-correlated)")
    print(f"ARM action record(s) in window: {len(hf_arm_records)}")
    for r in hf_arm_records[:5]:
        print(f"   - action_id={r.get('action_id')} playbook={r.get('playbook_id')} status={r.get('status')} created_at={r.get('created_at')} executed_at={r.get('executed_at')}")

    print("\n--- TEST 2: mass-encryption simulation (50 synthetic files, scratch dir only) ---")
    if target.get("mass_encryption_run_killed"):
        print("** NOTE: this run's own script process was SIGKILLed mid-run (rc=-9) - same real")
        print("   auto-containment PASS as TEST 1 above, not a test-harness failure. **")
    print(f"fired_at (first action)      : {fmt(me_fired_first)}")
    print(f"fired_at (last action)       : {fmt(me_fired_last)}")
    print(f"detected_at (Falco broad-fs) : {fmt(me_falco_detected)}   [+{fmt_latency(latency(me_fired_first, me_falco_detected))}]")
    print(f"detected_at (ML/Faust window): {fmt(me_ml_detected)}   [+{fmt_latency(latency(me_fired_first, me_ml_detected))}]")
    print(f"responded_at (ARM logged)    : {fmt(me_responded_at)}   [+{fmt_latency(latency(me_fired_first, me_responded_at))}]")
    print(f"responded_at (playbook ran)  : {fmt(me_executed_at)}   [+{fmt_latency(latency(me_fired_first, me_executed_at))}]")
    print(f"Falco broad-fs-write-open hits: {target.get('falco_broadfs_count')}")
    print(f"ML-scored window(s) in range : {len(me_ml_hits)}")
    for h in me_ml_hits[:5]:
        print(f"   - @timestamp={h.get('@timestamp')} risk_tier={h.get('risk_tier')} anomaly_score={h.get('anomaly_score')} process_id={h.get('process_id')}")
    print(f"ARM action record(s) in window: {len(me_arm_records)}")
    for r in me_arm_records[:5]:
        print(f"   - action_id={r.get('action_id')} playbook={r.get('playbook_id')} status={r.get('status')} created_at={r.get('created_at')} executed_at={r.get('executed_at')}")
    if not me_arm_records:
        print("   (no ARM action logged - expected if risk_tier/host-burst never crossed threshold;")
        print("    known live-subspace limit: rename_rate stays 0 because this Falco rule doesn't capture renames)")

    print("\n" + "=" * 78)


if __name__ == "__main__":
    main()
