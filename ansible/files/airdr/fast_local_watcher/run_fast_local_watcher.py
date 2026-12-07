#!/usr/bin/env python3
"""AI-RDR - local fast-path ransomware detector/containment agent.

Runs on airdr-target itself, reading Falco's local output directly (no
network hop), so a burst is seen in milliseconds instead of the tens of
seconds the Falco -> Falcosidekick -> Kafka -> Faust path can lag under
load - by which point a short-lived payload process may already have
exited.

Heuristics (any one tripping is sufficient), evaluated per pid over a
sliding window:

  1. write+delete burst - the classic open -> encrypt -> delete-original
     pattern. Thresholds mirror the platform's
     ml_pipeline/faust_app/app.py _is_fast_ransomware_burst() (duplicated,
     not imported, because the two live in different repositories).
  2. ransom-note spray - RULE_WRITE_OPEN events whose basename matches a
     short ransom-note name pattern in >= 3 DISTINCT directories. Added
     because a real sample tested in the lab never deleted anything: it
     sprayed ReadMeForDecrypt.txt filesystem-wide, which heuristic 1 can
     structurally never see. (strace was useless here - the sample kills
     its own tracer within ~5 ms - Falco's eBPF capture was not affected.)
  3. mass rename - >= 10 renames by the same pid within 2 s, fed by the
     "AIRDR Any file rename outside known-infra" Falco rule. The same
     sample renamed ~1,400 files (16-hex-char suffix) without any unlink
     or write-open event. (For comparison, Elastic's "Suspicious File
     Changes Activity Detected" uses ~25+/1 s on noisier telemetry.)

Event source: Falco's JSON file_output tailed directly (FALCO_SOURCE=file,
default; see falco_file_tail.py) - the journal path shares Falco's single
output worker with syslog and the synchronous HTTP output and was measured
up to ~60 s behind under load. FALCO_SOURCE=journal keeps the
`journalctl -f -o cat` path for comparison.

Containment (LOCAL_FAST_FREEZE_ENABLED, default off = observe-only): when
a heuristic trips, the watcher contains the pid locally (it already runs
as root on the target - no SSH hop) and reports the completed result to
ARM's POST /api/arm/fast_freeze with local_freeze_verified, so ARM skips
its own remote freeze. Release still goes through ARM's normal undo path.

Containment is layered and selectable via CONTAINMENT_LAYERS (comma list,
default "signal"):
  signal   - SIGSTOP + verification by reading /proc/<pid>/stat in a short
             retry loop (a single ps(1) call proved unreliable)
  cgroup   - cgroup v2 quarantine (cpu.max + io.max + freeze)
  bpf      - kprobe/bpf_override_return write denial for the quarantine
             cgroup (loaded once at startup)
  fanotify - FAN_OPEN_PERM deny, armed only while something is quarantined
SIGSTOP alone is not enough against a multi-threaded write storm: signal
delivery is deferred while a thread is blocked in a disk-I/O syscall, and
a continuous storm may never leave a gap. See airdr_containment.py.

A background sampler (CONTAINMENT_MEASURE_SECONDS, default 5, 0 = off)
records per-thread state, /proc/<pid>/io write counters, pending signals,
D-state wchan, cgroup frozen state and BPF deny counters after every
containment and appends a `containment_measurement` record to trips.jsonl
- the evidence of whether writes actually stopped. Non-signal layers hold
the pid for QUARANTINE_HOLD_SECONDS (default 240, ARM's corroboration
window); ARM's corroborated escalation SIGKILLs it. A pid still alive at
the deadline stays frozen (QUARANTINE_TIMEOUT_ACTION=hold, fail closed);
QUARANTINE_TIMEOUT_ACTION=release auto-thaws instead.

Safety: _critical_process_reason() only allows containing a pid whose
executable - resolved from /proc/<pid>/exe, not Falco's proc.exe field
(which can be a bare name) and not argv/comm (spoofable) - lies OUTSIDE
the package-managed system directories. Listing individual daemons was
whack-a-mole: in testing the heuristics tripped on auditd log rotation,
systemd-journald/logind, Postfix children and pid 1. Malware runs from a
dropped file, never from a package-installed directory.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import airdr_containment as containment  # noqa: E402
import falco_file_tail  # noqa: E402  (deployed alongside; see its docstring)

# Where Falco alerts are read from. "file" (default): Falco's JSON
# file_output, tailed directly. "journal": journalctl -f (slower under load).
FALCO_EVENT_SOURCE = os.environ.get("FALCO_EVENT_SOURCE", "file")
FALCO_EVENTS_FILE = os.environ.get("FALCO_EVENTS_FILE", falco_file_tail.DEFAULT_PATH)
# Falco field holding the PID to contain. proc.pid on a VM; proc.vpid when
# the watcher runs inside a container and Falco watches from the host.
FALCO_PID_FIELD = os.environ.get("AIRDR_FALCO_PID_FIELD", "proc.pid")

FALCO_UNIT = "falco-modern-bpf"

# Byte-for-byte copy of platform/ml_pipeline/faust_app/app.py's own
# RULE_WRITE_OPEN/RULE_SUSPICIOUS_DELETE/_FAST_BURST_* constants.
RULE_WRITE_OPEN = "AIRDR Any file write-open outside known-infra (broad, no path scoping)"
RULE_SUSPICIOUS_DELETE = "AIRDR Suspicious file delete after a write open in the same process"
BURST_WINDOW_SECONDS = 2.0
MIN_WRITE_EVENTS = 5
MIN_DELETE_EVENTS = 2

# Mass-rename heuristic (see module docstring).
RULE_RENAME = "AIRDR Any file rename outside known-infra (broad, no path scoping)"
MIN_RENAME_EVENTS = 10

# Ransom-note-spray heuristic. Case-insensitive substring match against the
# basename - short and generic (common ransom-note names), not tied to one
# family's exact wording.
RANSOM_NOTE_NAME_SUBSTRINGS = (
    "readme", "decrypt", "restore", "howto", "how_to", "ransom", "recover", "instruction",
)
# Real directories observed in one run (22:18:07, 74 matches in well
# under a second): the attacker's own note-drop rate is far faster than
# this window needs to be - 3 distinct directories is already a strong,
# low-false-positive signal (legitimate software essentially never
# creates matching filenames across multiple unrelated directories at
# all, let alone within 2s).
RANSOM_NOTE_MIN_DISTINCT_DIRS = 3

STATE_DIR = "/opt/airdr-fast-local-watcher"
TRIPS_LOG = os.path.join(STATE_DIR, "trips.jsonl")

# Same ARM host as run_m3_watcher.py's ARM_TRIGGER_URL, different route
# (covered by the target firewall's OUT -> airdr-detect tcp 5000 rule).
HOST = "airdr-target"
ARM_FAST_FREEZE_URL = os.environ.get("ARM_FAST_FREEZE_URL", "http://10.20.0.63:5000/api/arm/fast_freeze")


def _local_fast_freeze_enabled() -> bool:
    return os.environ.get("LOCAL_FAST_FREEZE_ENABLED", "0") == "1"


_VALID_LAYERS = ("signal", "cgroup", "bpf", "fanotify")


def _containment_layers() -> List[str]:
    raw = os.environ.get("CONTAINMENT_LAYERS", "signal")
    layers = [l.strip() for l in raw.split(",") if l.strip() in _VALID_LAYERS]
    return layers or ["signal"]


def _measure_seconds() -> float:
    try:
        return float(os.environ.get("CONTAINMENT_MEASURE_SECONDS", "5"))
    except ValueError:
        return 5.0


def _hold_seconds() -> float:
    try:
        return float(os.environ.get("QUARANTINE_HOLD_SECONDS", "240"))
    except ValueError:
        return 240.0


def _timeout_action() -> str:
    """What the hold deadline does to still-alive quarantined pids.

    "hold" (default): keep them frozen and log loudly - fail closed. In lab
    testing nothing on the ARM side always decides in time (e.g. ML scored
    a frozen payload benign, hash unknown to threat intel), so auto-thaw
    would release real ransomware. Wrongly releasing ransomware is the
    expensive error; a benign process frozen until an operator releases it
    (airdr_containment.py release|kill, or airdr_quarantine_admin.yml) is
    the cheap one.

    "release": thaw everything at the deadline."""
    v = os.environ.get("QUARANTINE_TIMEOUT_ACTION", "hold").strip().lower()
    return v if v in ("hold", "release") else "hold"


# Initialised once in main() (_init_containment) - None when the layer is
# not selected, so every call site can check cheaply.
_quarantine: Optional["containment.CgroupQuarantine"] = None
_bpf: Optional["containment.BpfWriteDeny"] = None
_fanotify: Optional["containment.FanotifyGate"] = None
_release_timer: Optional[threading.Timer] = None
# Serialises every trips.jsonl append: the main thread (_log_trip) and the
# per-trip measurement threads both append, and a large measurement record
# is split into several write() calls by Python's buffered I/O - without a
# lock two writers can interleave mid-line (seen once on airdr-target).
_trips_lock = threading.Lock()
_release_lock = threading.Lock()


def _init_containment() -> None:
    global _quarantine, _bpf, _fanotify
    layers = _containment_layers()
    if not (_local_fast_freeze_enabled() and set(layers) & {"cgroup", "bpf", "fanotify"}):
        return
    _quarantine = containment.CgroupQuarantine(
        throttle="cgroup" in layers, freeze="cgroup" in layers,
    )
    cgid = _quarantine.ensure()
    logging.info("containment: quarantine cgroup ready id=%s disk=%s", cgid, _quarantine.disk)
    if "bpf" in layers:
        _bpf = containment.BpfWriteDeny()
        result = _bpf.load(cgid)
        level = logging.ERROR if result["failed"] else logging.INFO
        logging.log(level, "containment: bpf deny-write %s", json.dumps(result))
    if "fanotify" in layers:
        _fanotify = containment.FanotifyGate()
        logging.info("containment: fanotify %s", json.dumps(_fanotify.start()))
    stale = _quarantine.members()
    if stale:
        logging.warning("containment: %d pid(s) already quarantined at startup %s - scheduling hold-deadline release", len(stale), stale)
        if _fanotify:
            _fanotify.arm()
        _schedule_release()


def _release_quarantine() -> None:
    global _release_timer
    with _release_lock:
        _release_timer = None
        if _quarantine is None:
            return
        if _timeout_action() == "hold":
            held = _quarantine.members()
            if held:
                logging.error(
                    "containment: hold deadline (%ss) reached with NO verdict - KEEPING pid(s) %s "
                    "frozen (QUARANTINE_TIMEOUT_ACTION=hold, fail closed). Operator: "
                    "python3 %s/airdr_containment.py release|kill|list",
                    _hold_seconds(), held, os.path.dirname(os.path.abspath(__file__)),
                )
                _log_hold_expired(held)
            return
        released = _quarantine.release_all()
        if _fanotify:
            _fanotify.disarm()
    logging.warning(
        "containment: hold deadline (%ss) reached, released still-alive pid(s) %s "
        "(no corroborated escalation killed them first)", _hold_seconds(), released,
    )


def _log_hold_expired(pids: List[int]) -> None:
    try:
        with _trips_lock, open(TRIPS_LOG, "a") as fh:
            fh.write(json.dumps({
                "type": "hold_expired_kept_frozen",
                "time": datetime.now(timezone.utc).isoformat(),
                "pids": pids,
                "hold_seconds": _hold_seconds(),
            }) + "\n")
    except OSError as exc:
        logging.error("could not append hold_expired record: %s", exc)


def _schedule_release() -> None:
    global _release_timer
    with _release_lock:
        if _release_timer is not None:
            _release_timer.cancel()
        _release_timer = threading.Timer(_hold_seconds(), _release_quarantine)
        _release_timer.daemon = True
        _release_timer.start()


def _quick_pre_sample(pid: int) -> Optional[Dict[str, Any]]:
    """Cheap (no /proc-wide scan) snapshot taken right BEFORE containment:
    cumulative write counters + process age, so the pre-containment
    average write rate can be compared with the post-containment rate
    without delaying the containment itself."""
    fields = containment._stat_fields(f"/proc/{pid}/stat")
    if fields is None:
        return None
    try:
        hz = os.sysconf("SC_CLK_TCK")
        uptime = float(open("/proc/uptime").read().split()[0])
        age = max(uptime - int(fields[19]) / hz, 0.001)
    except (OSError, ValueError, IndexError):
        age = None
    io = containment._io(pid)
    return {
        "tracer": containment.tracer_info(pid),
        "leader_state": fields[0],
        "process_age_s": round(age, 3) if age else None,
        "io": io,
        "avg_wchar_per_s": round(io.get("wchar", 0) / age) if age else None,
        "avg_syscw_per_s": round(io.get("syscw", 0) / age) if age else None,
    }


def _start_measurement(pid: int, reason: str, layers: List[str], t0: float,
                       pre: Optional[Dict[str, Any]], containment_detail: Dict[str, Any]) -> None:
    seconds = _measure_seconds()
    if seconds <= 0:
        return

    def run() -> None:
        try:
            result = containment.measure(pid, seconds, 0.1, _quarantine, _bpf, _fanotify, t0, pre)
        except Exception as exc:  # never let the sampler kill the watcher
            logging.error("containment measurement for pid=%s failed: %s", pid, exc)
            return
        record = {
            "record_type": "containment_measurement",
            "pid": pid,
            "trigger_reason": reason,
            "layers": layers,
            "containment": containment_detail,
            "measured_at_iso": datetime.now(timezone.utc).isoformat(),
            **result,
        }
        logging.warning("CONTAINMENT_MEASURE %s", json.dumps({k: v for k, v in record.items() if k != "series"}))
        with _trips_lock:
            try:
                with open(TRIPS_LOG, "a") as f:
                    f.write(json.dumps(record) + "\n")
            except OSError as exc:
                logging.error("Failed to append measurement to %s: %s", TRIPS_LOG, exc)

    threading.Thread(target=run, name=f"measure-{pid}", daemon=True).start()


def _contain_pid(pid: int, reason: str) -> Tuple[bool, Optional[str], Dict[str, Any]]:
    """Applies every selected layer, fastest-acting first. Never raises."""
    layers = _containment_layers()
    pre = _quick_pre_sample(pid)
    t0 = time.monotonic()
    detail: Dict[str, Any] = {"layers": layers}
    verified, error = False, None
    if _quarantine is not None:
        try:
            q = _quarantine.quarantine(pid)
            detail["quarantine"] = q
            if _fanotify is not None:
                _fanotify.arm()
                detail["fanotify_armed"] = True
            verified = bool(q["pid_confirmed_in_quarantine"])
            if not verified:
                error = f"pid not in quarantine cgroup after move: {q['move_failures']}"
            _schedule_release()
        except OSError as exc:
            error = f"quarantine failed: {exc}"
    if "signal" in layers:
        sig_verified, sig_error = _freeze_pid_locally(pid)
        detail["signal_verified"] = sig_verified
        detail["signal_error"] = sig_error
        if _quarantine is None:
            verified, error = sig_verified, sig_error
    detail["apply_ms"] = round((time.monotonic() - t0) * 1000, 2)
    _start_measurement(pid, reason, layers, t0, pre, detail)
    return verified, error, detail


# System-path allow-list (see module docstring). Only a pid whose real
# executable lies OUTSIDE these package-managed directories may be
# contained; malware runs from a dropped file, never from here. This is a
# structural backstop checked regardless of which heuristic fired - no
# threshold tuning can rule out ambient bursts on a busy host. A match is
# still logged as a trip, but no freeze is attempted and nothing is
# reported to ARM.
_CRITICAL_PIDS = frozenset({0, 1})
_SYSTEM_EXE_PREFIXES = (
    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
    "/lib/", "/usr/lib/", "/lib64/", "/usr/lib64/",
)


def _resolve_live_exe_path(pid: int) -> Optional[str]:
    """Resolves /proc/<pid>/exe - the kernel's record of the binary this pid
    actually runs. Falco's proc.exe can be a BARE name (e.g. "qmgr" for
    Postfix children), which defeats the _SYSTEM_EXE_PREFIXES startswith()
    check however the list is extended. /proc/<pid>/exe is always an
    absolute path for a live pid (raises if it has exited - the caller then
    falls back to Falco's field). It cannot be spoofed via argv[0]/comm."""
    try:
        resolved = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None
    # A binary that was unlinked after exec (self-deleting malware does
    # this) reads back with a " (deleted)" suffix - strip it so the path
    # comparison below still works, but note this case is inherently NOT
    # something that should ever match a known system directory in
    # practice (package-managed binaries are not deleted out from under
    # a running process during normal operation).
    suffix = " (deleted)"
    if resolved.endswith(suffix):
        resolved = resolved[: -len(suffix)]
    return resolved


def _critical_process_reason(pid: int, fields: Dict[str, Any]) -> Optional[str]:
    """Returns a human-readable reason if this (pid, fields) must never be
    frozen locally, else None. Checked once, in `_maybe_freeze_and_report()`,
    independent of which of the 3 heuristics triggered the call."""
    if pid in _CRITICAL_PIDS:
        return f"pid {pid} is a reserved/init pid"
    exe = _resolve_live_exe_path(pid)
    if exe is None:
        exe = fields.get("proc.exe")
    if isinstance(exe, str) and exe.startswith(_SYSTEM_EXE_PREFIXES):
        return f"proc.exe={exe!r} is under a known system directory"
    return None

# {pid: [(wall_time, rule), ...]}, pruned to BURST_WINDOW_SECONDS on every
# event - same sliding-window shape as the Faust version's own per-entity
# dict, just keyed by bare pid (one host, no host_id axis needed here).
_activity: Dict[int, List[Tuple[float, str]]] = {}

# {pid: [(wall_time, parent_dir), ...]} - same sliding-window shape as
# _activity above, but tracking distinct directories a ransom-note-named
# file was just written into, for the spray heuristic.
_ransom_note_activity: Dict[int, List[Tuple[float, str]]] = {}

# {pid: [wall_time, ...]} - same sliding-window shape again, for the
# mass-rename heuristic. No per-event detail needed beyond the
# timestamp - volume alone is the signal, same as Elastic's own
# production rule design (see module docstring).
_rename_activity: Dict[int, List[float]] = {}

# Once a pid has tripped, never re-log it - a real burst keeps generating
# matching events every poll for as long as the process lives, and this
# is observe-only, so repeat-logging the same already-answered question
# would just be noise. Not persisted across restarts (deliberately - a
# restart during an attack SHOULD be able to re-detect).
_tripped_pids: set[int] = set()


def _parse_falco_time(raw: Any, fallback: float) -> float:
    """Falco's `time` field: ISO-8601 with nanosecond fractional seconds and
    a literal `Z`, e.g. "2026-01-01T12:00:00.000000000Z".

    Truncated to microseconds and given an explicit +00:00 by hand: Ubuntu
    22.04's Python 3.10 fromisoformat() rejects both the 9-digit fraction
    and the bare Z (silently falling back to receive time would hide any
    Falco-output backlog). Falls back to receive time (never raises) if the
    field is missing or malformed."""
    if not isinstance(raw, str):
        return fallback
    try:
        ts = raw.strip()
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        m = re.match(r"^(.*T\d\d:\d\d:\d\d)(?:\.(\d+))?(.*)$", ts)
        if m:
            frac = (m.group(2) or "")[:6]
            ts = m.group(1) + ("." + frac if frac else "") + m.group(3)
        return datetime.fromisoformat(ts).timestamp()
    except ValueError:
        return fallback


def _record_event(pid: int, rule: str, event_time: float) -> Tuple[int, int, float]:
    """Appends this event, prunes anything older than BURST_WINDOW_SECONDS,
    and returns (write_count, delete_count, first_event_time_in_window).
    Drops the pid's dict entry entirely once its window empties out, so a
    long-running service doesn't accumulate one permanent entry per
    distinct short-lived process it has ever seen (a single detonation can
    spawn hundreds)."""
    activity = _activity.setdefault(pid, [])
    activity.append((event_time, rule))
    cutoff = event_time - BURST_WINDOW_SECONDS
    while activity and activity[0][0] < cutoff:
        activity.pop(0)
    if not activity:
        del _activity[pid]
        return 0, 0, event_time
    writes = sum(1 for _, r in activity if r == RULE_WRITE_OPEN)
    deletes = sum(1 for _, r in activity if r == RULE_SUSPICIOUS_DELETE)
    return writes, deletes, activity[0][0]


def _is_burst(write_count: int, delete_count: int) -> bool:
    return write_count >= MIN_WRITE_EVENTS and delete_count >= MIN_DELETE_EVENTS


def _is_ransom_note_name(path: str) -> bool:
    basename = path.rsplit("/", 1)[-1].lower()
    return any(s in basename for s in RANSOM_NOTE_NAME_SUBSTRINGS)


def _record_ransom_note_event(pid: int, parent_dir: str, event_time: float) -> Tuple[int, float]:
    """Same sliding-window shape as _record_event() - appends, prunes to
    BURST_WINDOW_SECONDS, returns (distinct_dir_count, first_event_time).
    Drops the pid's entry once empty, same reasoning as _record_event()."""
    activity = _ransom_note_activity.setdefault(pid, [])
    activity.append((event_time, parent_dir))
    cutoff = event_time - BURST_WINDOW_SECONDS
    while activity and activity[0][0] < cutoff:
        activity.pop(0)
    if not activity:
        del _ransom_note_activity[pid]
        return 0, event_time
    distinct_dirs = len({d for _, d in activity})
    return distinct_dirs, activity[0][0]


def _is_ransom_note_spray(distinct_dir_count: int) -> bool:
    return distinct_dir_count >= RANSOM_NOTE_MIN_DISTINCT_DIRS


def _record_rename_event(pid: int, event_time: float) -> Tuple[int, float]:
    """Same sliding-window shape as _record_event()/_record_ransom_note_event()
    - appends, prunes to BURST_WINDOW_SECONDS, returns (rename_count,
    first_event_time). Drops the pid's entry once empty, same reasoning."""
    activity = _rename_activity.setdefault(pid, [])
    activity.append(event_time)
    cutoff = event_time - BURST_WINDOW_SECONDS
    while activity and activity[0] < cutoff:
        activity.pop(0)
    if not activity:
        del _rename_activity[pid]
        return 0, event_time
    return len(activity), activity[0]


def _is_mass_rename(rename_count: int) -> bool:
    return rename_count >= MIN_RENAME_EVENTS


# Retry budget for _freeze_pid_locally()'s post-SIGSTOP verification:
# 10 checks, 10 ms apart, ~100 ms worst case.
_FREEZE_VERIFY_ATTEMPTS = 10
_FREEZE_VERIFY_INTERVAL_SECONDS = 0.01


def _read_proc_state(pid: int) -> Optional[str]:
    """Reads the single process-state character (e.g. 'R', 'S', 'T', 'Z')
    directly from /proc/<pid>/stat - no subprocess, no fork/exec. Returns
    None if the pid no longer exists. Format is "<pid> (<comm>) <state>
    ..."; comm can itself contain ")" (a malicious binary could even name
    itself that deliberately), so this finds the LAST ")" rather than the
    first, which is the only parse that can never be desynced by comm
    content - the kernel guarantees everything after it is the fixed
    field list starting with state."""
    try:
        with open(f"/proc/{pid}/stat", "r") as f:
            raw = f.read()
    except OSError:
        return None
    close_paren = raw.rfind(")")
    if close_paren == -1:
        return None
    rest = raw[close_paren + 1:].split()
    return rest[0] if rest else None


def _freeze_pid_locally(pid: int) -> Tuple[bool, Optional[str]]:
    """SIGSTOP + verify, executed locally. Never raises - every failure mode
    (already exited, kill() denied, process never actually stops) becomes
    (False, <reason>).

    Verification reads /proc/<pid>/stat directly in a short retry loop
    (10x over ~100 ms). A single `ps -o stat=` check proved unreliable: it
    reported "not stopped" for a payload that had received SIGSTOP (which
    userspace cannot catch or ignore) - a single sample of a state
    transition that is not instantaneous, plus fork/exec delay."""
    try:
        os.kill(pid, signal.SIGSTOP)
    except ProcessLookupError:
        return False, "process exited before SIGSTOP could be sent"
    except OSError as exc:
        return False, f"SIGSTOP failed: {exc}"

    last_state: Optional[str] = None
    for attempt in range(_FREEZE_VERIFY_ATTEMPTS):
        state = _read_proc_state(pid)
        if state is None:
            return False, "process exited between SIGSTOP and verification"
        last_state = state
        if state.upper().startswith("T"):
            return True, None
        if attempt < _FREEZE_VERIFY_ATTEMPTS - 1:
            time.sleep(_FREEZE_VERIFY_INTERVAL_SECONDS)
    return False, (
        f"process never reported a stopped state after SIGSTOP "
        f"(last seen: {last_state!r}, {_FREEZE_VERIFY_ATTEMPTS} checks "
        f"over ~{_FREEZE_VERIFY_ATTEMPTS * _FREEZE_VERIFY_INTERVAL_SECONDS * 1000:.0f}ms)"
    )


def _report_fast_freeze_to_arm(
    pid: int, fields: Dict[str, Any], reason: str, first_event_time: float,
    verified: bool, error: Optional[str], extra: Dict[str, Any],
) -> None:
    """Mirrors run_m3_watcher.py's own post_to_arm() exactly - never raises,
    a failed POST is logged and dropped. The freeze has ALREADY happened
    locally by the time this is called, so an ARM outage here only means
    the dashboard/audit trail doesn't see it yet, not that the process
    stays unfrozen - same degraded-mode discipline that watcher already
    established for this exact caller shape (a watcher on airdr-target
    itself, reporting to ARM on airdr-detect)."""
    payload = {
        "host": HOST,
        "entity": f"{HOST}:{pid}",
        "process_id": pid,
        "process_name": fields.get("proc.pname"),
        "process_exe": fields.get("proc.exe"),
        "trigger_reason": reason,
        "trigger_timestamp": datetime.fromtimestamp(first_event_time, tz=timezone.utc).isoformat(),
        "local_freeze_verified": verified,
        "local_freeze_error": error,
        "detail": extra,
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        ARM_FAST_FREEZE_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            logging.warning(
                "ARM fast-freeze report: %s for pid=%s reason=%s verified=%s",
                resp.status, pid, reason, verified,
            )
    except (urllib.error.URLError, OSError) as exc:
        logging.error(
            "Failed to POST fast-freeze report to ARM (pid=%s reason=%s): %s", pid, reason, exc,
        )


def _maybe_freeze_and_report(
    pid: int, fields: Dict[str, Any], reason: str, first_event_time: float, extra: Dict[str, Any],
) -> Tuple[Optional[bool], Optional[str]]:
    """Returns (verified, error), both None when LOCAL_FAST_FREEZE_ENABLED
    is off - the PoC's own default, same "disabled is indistinguishable
    from not existing" discipline arm.py's own fast-freeze gates already
    use. Freeze happens FIRST, before logging or reporting - the entire
    value of this watcher's local vantage point is speed, and the other
    two can tolerate a little more latency than the freeze itself can."""
    if not _local_fast_freeze_enabled():
        return None, None
    critical_reason = _critical_process_reason(pid, fields)
    if critical_reason is not None:
        logging.warning(
            "Refusing to freeze pid=%s for %s trip: %s (critical-process allow-list)",
            pid, reason, critical_reason,
        )
        return None, None
    verified, error, detail = _contain_pid(pid, reason)
    extra["containment"] = detail
    _report_fast_freeze_to_arm(pid, fields, reason, first_event_time, verified, error, extra)
    return verified, error


def _log_trip(reason: str, pid: int, fields: Dict[str, Any], received_at: float, first_event_time: float, extra: Dict[str, Any]) -> None:
    record = {
        "trigger_reason": reason,
        "tripped_at_iso": datetime.fromtimestamp(received_at, tz=timezone.utc).isoformat(),
        "pid": pid,
        "process_name": fields.get("proc.pname"),
        "process_exe": fields.get("proc.exe"),
        "process_cmdline": fields.get("proc.cmdline"),
        "burst_window_seconds": BURST_WINDOW_SECONDS,
        "first_event_at_iso": datetime.fromtimestamp(first_event_time, tz=timezone.utc).isoformat(),
        # This service's own detection latency - how long after the FIRST
        # contributing event it took to recognize the pattern. Separate
        # from (and should be far smaller than) "gap_detonation_to_X" -
        # that also includes however long it took the malware to even
        # start generating qualifying events, which this service has no
        # visibility into and shouldn't claim credit or blame for.
        "gap_first_event_to_trip_seconds": round(received_at - first_event_time, 3),
        **extra,
    }
    local_freeze_verified = extra.get("local_freeze_verified")
    if local_freeze_verified is None:
        logging.warning("TRIP (observe-only, no freeze): %s", json.dumps(record))
    else:
        logging.warning("TRIP (froze pid=%d, verified=%s): %s", pid, local_freeze_verified, json.dumps(record))
    with _trips_lock:
        try:
            with open(TRIPS_LOG, "a") as f:
                f.write(json.dumps(record) + "\n")
        except OSError as exc:
            logging.error("Failed to append to %s: %s", TRIPS_LOG, exc)


def handle_line(line: str) -> None:
    line = line.strip()
    if not line.startswith("{"):
        return
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return

    rule = event.get("rule")
    if rule not in (RULE_WRITE_OPEN, RULE_SUSPICIOUS_DELETE, RULE_RENAME):
        return

    fields = event.get("output_fields") or {}
    pid = fields.get(FALCO_PID_FIELD)
    if not isinstance(pid, int) or pid <= 0:
        return

    received_at = time.time()
    event_time = _parse_falco_time(event.get("time"), fallback=received_at)

    writes = deletes = 0
    first_burst_event_time = event_time
    if rule in (RULE_WRITE_OPEN, RULE_SUSPICIOUS_DELETE):
        writes, deletes, first_burst_event_time = _record_event(pid, rule, event_time)

    distinct_dirs = 0
    first_note_event_time = event_time
    fd_name = fields.get("fd.name")
    if rule == RULE_WRITE_OPEN and isinstance(fd_name, str) and _is_ransom_note_name(fd_name):
        parent_dir = fd_name.rsplit("/", 1)[0] if "/" in fd_name else fd_name
        distinct_dirs, first_note_event_time = _record_ransom_note_event(pid, parent_dir, event_time)

    rename_count = 0
    first_rename_event_time = event_time
    if rule == RULE_RENAME:
        rename_count, first_rename_event_time = _record_rename_event(pid, event_time)

    if pid in _tripped_pids:
        return

    if _is_burst(writes, deletes):
        _tripped_pids.add(pid)
        extra = {"write_count": writes, "delete_count": deletes}
        verified, error = _maybe_freeze_and_report(pid, fields, "write_delete_burst", first_burst_event_time, extra)
        _log_trip(
            "write_delete_burst", pid, fields, received_at, first_burst_event_time,
            {**extra, "local_freeze_verified": verified, "local_freeze_error": error},
        )
    elif _is_ransom_note_spray(distinct_dirs):
        _tripped_pids.add(pid)
        extra = {"distinct_directory_count": distinct_dirs, "last_note_path": fd_name}
        verified, error = _maybe_freeze_and_report(pid, fields, "ransom_note_spray", first_note_event_time, extra)
        _log_trip(
            "ransom_note_spray", pid, fields, received_at, first_note_event_time,
            {**extra, "local_freeze_verified": verified, "local_freeze_error": error},
        )
    elif _is_mass_rename(rename_count):
        _tripped_pids.add(pid)
        extra = {"rename_count": rename_count, "last_old_path": fields.get("evt.arg.oldpath"), "last_new_path": fields.get("evt.arg.newpath")}
        verified, error = _maybe_freeze_and_report(pid, fields, "mass_rename_burst", first_rename_event_time, extra)
        _log_trip(
            "mass_rename_burst", pid, fields, received_at, first_rename_event_time,
            {**extra, "local_freeze_verified": verified, "local_freeze_error": error},
        )


def _follow_falco_journal() -> None:
    """One journalctl -f lifetime. Raises/returns on its own exit (e.g.
    journald restart) so main()'s loop can restart it - never meant to
    run forever on a single Popen, journald itself isn't guaranteed to
    either."""
    proc = subprocess.Popen(
        ["journalctl", "-u", FALCO_UNIT, "-f", "-o", "cat", "-n", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            handle_line(line)
    finally:
        proc.terminate()


def _follow_falco_file() -> None:
    """Tails Falco's JSON file_output forever (survives copytruncate and
    rotation). Records the read lag of each event so trips show the real
    Falco-event -> watcher gap."""
    for line in falco_file_tail.follow(FALCO_EVENTS_FILE, start_at_end=True):
        handle_line(line)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    os.makedirs(STATE_DIR, exist_ok=True)
    logging.info(
        "Fast local watcher started: unit=%s window=%ss "
        "burst(min_writes=%d min_deletes=%d) ransom_note_spray(min_distinct_dirs=%d) "
        "mass_rename(min_renames=%d) local_fast_freeze_enabled=%s "
        "system_exe_prefixes=%d",
        FALCO_UNIT, BURST_WINDOW_SECONDS, MIN_WRITE_EVENTS, MIN_DELETE_EVENTS,
        RANSOM_NOTE_MIN_DISTINCT_DIRS, MIN_RENAME_EVENTS, _local_fast_freeze_enabled(),
        len(_SYSTEM_EXE_PREFIXES),
    )
    logging.info(
        "containment layers=%s measure_seconds=%s hold_seconds=%s timeout_action=%s",
        _containment_layers(), _measure_seconds(), _hold_seconds(), _timeout_action(),
    )
    try:
        _init_containment()
    except OSError as exc:
        # Degrade to the original signal path rather than not running at all.
        logging.error("containment init failed, falling back to signal-only: %s", exc)
        global _quarantine, _bpf, _fanotify
        _quarantine = _bpf = _fanotify = None
        os.environ["CONTAINMENT_LAYERS"] = "signal"
    logging.info("falco event source=%s file=%s", FALCO_EVENT_SOURCE, FALCO_EVENTS_FILE)
    while True:
        try:
            if FALCO_EVENT_SOURCE == "journal":
                _follow_falco_journal()
            else:
                _follow_falco_file()
        except (OSError, subprocess.SubprocessError) as exc:
            logging.error("falco %s reader died, restarting in 2s: %s", FALCO_EVENT_SOURCE, exc)
        else:
            logging.warning("falco %s reader exited cleanly, restarting in 2s", FALCO_EVENT_SOURCE)
        time.sleep(2)


if __name__ == "__main__":
    main()
