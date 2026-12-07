#!/usr/bin/env python3
"""
AI-RDR - production entrypoint for the team's M3 honeyfile watcher.

decoy_registry.py and m3_checkpoint3.py come from this repository's m3/
folder and are deployed next to this file. This file is the glue that turns them into a running detector on
airdr-target instead of M3's demo test lab:
  - registers the host's real decoy files (the ones setup_airdr_target.yml
    seeds under /srv/finance and /srv/records) with DecoyRegistry;
  - supplies HoneyfileWatcher's on_alert callback, POSTing straight to
    ARM's /api/arm/trigger.

Runs ALONGSIDE the Falco honeyfile rule (setup_airdr_falco_honeyfile_watch.yml),
deliberately: M3 gives operation-aware cooldown/dedup and correlated
rename/move detection; Falco gives process attribution (proc.exe/pid/
cmdline) that inotify structurally cannot. Each path produces its own
ActionRecord - two corroborating detections, not a duplicate to suppress.

Because inotify carries no PID, _correlate_with_falco() matches the alert's
file path against Falco's recent output (same file, same moment) and lifts
proc.pid/exe/cmdline/pname into the ARM payload (Falco rather than auditd:
host audit volume makes auditd an unreliable near-real-time source).

ARM (platform/backend/arm.py) already special-cases
honeyfile_triggered - always PB-04, critical/high tier regardless of ML
risk score - and enriches the trigger with the most recent ML detection for
the host; this script only has to produce a trigger in that shape.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from decoy_registry import DecoyRegistry  # noqa: E402
from m3_checkpoint3 import Alert, HoneyfileWatcher, load_registry_safe  # noqa: E402

try:  # deployed alongside by setup_airdr_falco_fast_output_path.yml
    import falco_file_tail  # noqa: E402
except ImportError:  # older deploy: journal-only correlation
    falco_file_tail = None


HOST = "airdr-target"
# Overridable via the systemd unit (setup_airdr_m3_honeyfile_watcher.yml).
ARM_TRIGGER_URL = os.environ.get("ARM_TRIGGER_URL", "http://10.20.0.63:5000/api/arm/trigger")
STATE_DIR = "/opt/airdr-m3-honeyfile"
REGISTRY_FILE = os.path.join(STATE_DIR, "registry.json")

# Same 7 real decoys setup_airdr_target.yml seeds - kept as a literal list
# here (not read from the filesystem at watcher-start) so a decoy that
# gets deleted/renamed by a real attack still has its ORIGINAL path known
# to the registry on the next restart, matching DecoyRegistry.add()'s own
# idempotent-by-exact-path behavior.
REAL_DECOYS = [
    "/srv/finance/Q3_2026_Payroll_Master.xlsx",
    "/srv/finance/Vendor_Payments_2026.xlsx",
    "/srv/finance/Executive_Compensation_2026.xlsx",
    "/srv/records/Employee_SSN_Records.pdf",
    "/srv/records/Client_Contracts_Signed.pdf",
    "/srv/records/patient_database_backup.sql",
    "/srv/records/customer_pii_export.sql",
]


def build_registry() -> DecoyRegistry:
    """Loads any existing registry (so a restart doesn't lose a decoy's
    deactivated/moved state - e.g. mid-incident), then (re-)registers
    every real decoy by its own idempotent add() (a duplicate exact path
    is a no-op, per decoy_registry.py's own docstring)."""
    reg = load_registry_safe(REGISTRY_FILE)
    for path in REAL_DECOYS:
        reg.add(path)
    reg.save(REGISTRY_FILE)
    return reg


FALCO_UNIT = "falco-modern-bpf"
FALCO_HONEYFILE_RULE = "AIRDR Honeyfile access"
FALCO_CORRELATION_WINDOW_SECONDS = 3.0
# M3's inotify delivery is FASTER than Falco's eBPF -> format -> output
# pipeline for the same syscall (observed: correlation query 16 ms after
# Falco's event, line not yet flushed). A one-shot query right after the
# inotify event is not reliable; a few short retries give ~1 s of slack,
# still far under M3's 5 s per-decoy cooldown.
FALCO_CORRELATION_RETRIES = 5
FALCO_CORRELATION_RETRY_DELAY_SECONDS = 0.2


def _correlate_with_falco(file_path: str, within_seconds: float = FALCO_CORRELATION_WINDOW_SECONDS) -> Optional[Dict[str, Any]]:
    """Best-effort process attribution for an M3 alert.

    inotify carries no PID. An auditd watch on the decoy paths exists, but
    with host-wide audit rules active (hundreds of thousands of events per
    hour) `ausearch -k airdr_honeyfile_access` was observed returning
    nothing for over an hour across several real touches - most likely
    backlog/rate-limit drops. Falco's own honeyfile rule captures
    proc.exe/pid/cmdline/pname via eBPF for the same touches and does not
    share that failure mode, so correlate with Falco's recent output: same
    file path, a tight time window, retried a few times (see
    FALCO_CORRELATION_RETRIES). Returns None (never raises) if nothing
    correlates - the ARM payload is still sent, just without process
    attribution."""
    for attempt in range(FALCO_CORRELATION_RETRIES):
        match = _query_falco_once(file_path, within_seconds)
        if match is not None:
            return match
        if attempt < FALCO_CORRELATION_RETRIES - 1:
            time.sleep(FALCO_CORRELATION_RETRY_DELAY_SECONDS)
    return None


def _query_falco_once(file_path: str, within_seconds: float) -> Optional[Dict[str, Any]]:
    """One Falco output query + parse - see _correlate_with_falco() for why
    this is retried.

    Matches `fd.name` AND `evt.arg.oldpath`/`evt.arg.newpath`: ransomware
    typically RENAMES a decoy (appends an extension) without open()ing it,
    and `fd.name` is NULL for the rename syscall family (two path
    arguments, no fd). `file_path` is always the decoy's ORIGINAL path, so
    for a rename it equals `oldpath`.

    Queries a TIME window (`--since @<epoch>` / read_since()), not the last
    N lines: Falco's output also carries every other rule's events, and a
    line-count window shrinks under load until the honeyfile line scrolls
    out (observed correlation rates of ~45-100 percent depending on ambient
    traffic before this)."""
    since_epoch = time.time() - within_seconds - 1.0  # 1s margin: covers this call's own runtime + clock-read skew, never the actual source of a miss
    # Read Falco's JSON file_output directly when available.
    # syslog_output (-> journald) is disabled by
    # setup_airdr_falco_fast_output_path.yml because it throttled Falco's
    # single output worker; the journal path stays as fallback.
    events = None
    if falco_file_tail is not None and os.path.exists(falco_file_tail.DEFAULT_PATH):
        try:
            events = falco_file_tail.read_since(since_epoch)
        except OSError as exc:
            logging.warning("Falco file correlation failed, trying journal: %s", exc)
    if events is None:
        try:
            out = subprocess.run(
                ["journalctl", "-u", FALCO_UNIT, "--no-pager", "--since", f"@{since_epoch:.0f}", "-o", "cat"],
                capture_output=True, text=True, timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logging.warning("Falco correlation skipped (journalctl failed): %s", exc)
            return None
        events = []
        for line in out.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    now = time.time()
    best: Optional[Dict[str, Any]] = None
    best_evt_time = None
    for event in events:
        if event.get("rule") != FALCO_HONEYFILE_RULE:
            continue
        fields = event.get("output_fields") or {}
        if file_path not in (
            fields.get("fd.name"),
            fields.get("evt.arg.oldpath"),
            fields.get("evt.arg.newpath"),
        ):
            continue
        evt_time_ns = fields.get("evt.time")
        if not isinstance(evt_time_ns, (int, float)):
            continue
        evt_time = evt_time_ns / 1e9
        if abs(now - evt_time) > within_seconds:
            continue
        if best_evt_time is None or evt_time > best_evt_time:
            best_evt_time = evt_time
            best = fields

    if best is None:
        return None
    return {
        "process_id": best.get("proc.pid"),
        "process_name": best.get("proc.pname"),
        "process_exe": best.get("proc.exe"),
        "process_cmdline": best.get("proc.cmdline"),
    }


def post_to_arm(alert: Alert) -> None:
    """HoneyfileWatcher's on_alert callback. Never raises - a failed POST
    is logged and dropped, same degraded-mode discipline the rest of this
    pipeline already follows (an ARM outage must not crash the watcher
    that's trying to report to it)."""
    payload = {
        "host": HOST,
        # Per-decoy, not per-host: ARM's own compute_action_id() keys on
        # (playbook_id, entity, host, trigger_timestamp) for dedup, and
        # M3's own cooldown (5s per decoy+operation, m3_checkpoint3.py)
        # already prevents a flood for the SAME decoy - a distinct entity
        # per decoy lets ARM's dashboard tell them apart instead of
        # collapsing every decoy touch onto one shared "airdr-target" row.
        "entity": f"{HOST}:m3-{alert.decoy_id}",
        "honeyfile_triggered": True,
        "signals": ["honeyfile"],
        "file_path": alert.path,
        "source": "m3_inotify",
        "trigger_timestamp": datetime.now(timezone.utc).isoformat(),
        "m3": {
            "decoy_id": alert.decoy_id,
            "operation": alert.operation,
            "event_flags": alert.event_flags,
            "details": alert.details,
        },
    }

    proc = _correlate_with_falco(alert.path)
    if proc is not None:
        # process_id at top level matches the same field Faust's own
        # _build_trigger_payload() already uses (ml_pipeline/faust_app/
        # app.py) - ARM's own handle_trigger() doesn't require it, but
        # the dashboard's existing process-identity display already
        # expects it in this shape when present.
        if proc.get("process_id") is not None:
            payload["process_id"] = proc["process_id"]
        # process_name is promoted to the top level as well: a honeyfile
        # trigger has no ml_detection, and the dashboard falls back to
        # trigger.process_name when ml_detection is absent.
        if proc.get("process_name"):
            payload["process_name"] = proc["process_name"]
        payload["m3"]["correlated_process"] = proc
        logging.info(
            "Correlated decoy=%s op=%s with Falco: pid=%s exe=%s",
            alert.decoy_id, alert.operation, proc.get("process_id"), proc.get("process_exe"),
        )
    else:
        logging.info(
            "No Falco correlation found for decoy=%s op=%s within %ss - sending without process attribution",
            alert.decoy_id, alert.operation, FALCO_CORRELATION_WINDOW_SECONDS,
        )

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        ARM_TRIGGER_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            logging.info(
                "ARM %s for decoy=%s op=%s path=%s",
                resp.status, alert.decoy_id, alert.operation, alert.path,
            )
    except (urllib.error.URLError, OSError) as exc:
        logging.error(
            "Failed to POST M3 alert to ARM (decoy=%s op=%s): %s",
            alert.decoy_id, alert.operation, exc,
        )


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    os.makedirs(STATE_DIR, exist_ok=True)
    reg = build_registry()
    watcher = HoneyfileWatcher(
        reg, registry_file=REGISTRY_FILE, on_alert=post_to_arm, verbose=False,
    )
    logging.info(
        "M3 honeyfile watcher started: %d active decoys across %d watched directories, posting to %s",
        len(reg.active_decoys()), len(watcher.wd_map), ARM_TRIGGER_URL,
    )
    watcher.run()


if __name__ == "__main__":
    main()
