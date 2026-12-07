#!/usr/bin/env python3
"""AI-RDR - layered local containment for the fast local watcher.

Why this exists: in lab testing against a real ransomware sample the
detection -> SIGSTOP latency was ~0 s, yet
the payload kept running (state alternating R/D, never T, CPU time
climbing). A signal is only acted on when a thread returns to user mode; a
thread blocked inside a disk-I/O syscall defers it, and a group stop only
completes once EVERY thread reaches that point - a multi-threaded write
storm may never leave such a gap. Signal-based containment alone cannot
close that, so this module adds three layers that do not depend on signal
delivery, plus a measurement sampler that proves (or disproves) each one:

  A  cgroup  - move the pid (+ descendants) into a dedicated cgroup v2
               leaf /sys/fs/cgroup/airdr-quarantine with cpu.max (0.1% of
               one CPU) + io.max (rbps/wbps ~1 MiB/s on the root disk),
               then cgroup.freeze=1. CPU bandwidth and block-I/O throttling
               act in the scheduler / block layer, not via signals; the
               freezer additionally covers every thread and later fork.
               Fully reversible (move back out, limits stay on the empty
               cgroup). Escalation = cgroup.kill-equivalent (SIGKILL every
               member; 5.15 has no cgroup.kill file, it landed in 5.14 -
               see _kill_members() for the check).
  B  bpf     - a kprobe + bpf_override_return() program on every file-
               mutating syscall (write/pwrite/writev/open*/creat/rename*/
               unlink*/truncate/fallocate/copy_file_range/sendfile/splice/
               io_submit/io_uring_enter). If the CALLING task's cgroup id is
               the quarantine cgroup's, the syscall returns -EPERM before it
               ever runs. A thread already blocked mid-write finishes that
               one write; every subsequent write is refused in the kernel,
               regardless of what other threads are doing. Loaded ONCE at
               service start (predicate is a single helper call + compare
               for every other process on the host), so arming costs
               nothing at trip time - moving the pid into the cgroup (layer
               A's first step) IS the arming. Hand-assembled BPF loaded via
               raw bpf()/perf_event_open() syscalls through ctypes: no
               bpftool/bcc/bpftrace/clang needed, so airdr-target's
               default-deny egress firewall stays exactly as it is.
               Requires CONFIG_BPF_KPROBE_OVERRIDE=y and the syscall wrappers
               being on the error-injection list - both verified on the
               lab target (Ubuntu 22.04, kernel 5.15).
  C  fanotify - FAN_OPEN_PERM mark on the root filesystem, ARMED ONLY WHILE
               the quarantine has members: every open() on / waits for this
               daemon's verdict, and opens by quarantined pids get FAN_DENY
               (EPERM). Weaker than B (gates open(), not write() on an fd
               already held) and adds latency to every open host-wide while
               armed, which is exactly why it is never armed by default.
               The handler thread only reads /proc (a different superblock),
               so it can never deadlock waiting on its own permission event.

Measurement (always available, any layer combination, including the old
SIGSTOP-only path): a background sampler records, every 100ms for N
seconds after containment, the per-thread state histogram, the leader's
state, cumulative CPU ticks, /proc/<pid>/io (wchar/syscw/write_bytes),
SigPnd/ShdPnd, D-state wchan, descendant count, cgroup.events frozen, and
layer B's per-syscall deny counters. The one success metric that matters
is whether wchar/syscw stop increasing - not whether the leader shows 'T'.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import json
import logging
import os
import signal
import struct
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

QUARANTINE_CGROUP = "/sys/fs/cgroup/airdr-quarantine"
CGROUP_ROOT = "/sys/fs/cgroup"

# 0.1% of one CPU: 1ms quota per 1s period (kernel minimum quota is 1ms).
DEFAULT_CPU_MAX = "1000 1000000"
DEFAULT_IO_BPS = 1024 * 1024

_libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
_libc.syscall.restype = ctypes.c_long

# x86_64 syscall numbers.
_NR_PERF_EVENT_OPEN = 298
_NR_FANOTIFY_INIT = 300
_NR_FANOTIFY_MARK = 301
_NR_BPF = 321


def _write(path: str, value: str) -> None:
    with open(path, "w") as f:
        f.write(value)


def _read(path: str) -> Optional[str]:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


# --------------------------------------------------------------------------
# /proc helpers (shared by every layer and by the sampler)
# --------------------------------------------------------------------------

def _stat_fields(path: str) -> Optional[List[str]]:
    raw = _read(path)
    if raw is None:
        return None
    close = raw.rfind(")")
    return raw[close + 1:].split() if close != -1 else None


def proc_cgroup(pid: int) -> Optional[str]:
    raw = _read(f"/proc/{pid}/cgroup")
    if raw is None:
        return None
    for line in raw.splitlines():
        if line.startswith("0::"):
            return line[3:]
    return None


def descendants(pid: int) -> List[int]:
    """pid's live descendants (not pid itself), via one /proc scan."""
    children: Dict[int, List[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        fields = _stat_fields(f"/proc/{entry}/stat")
        if fields and len(fields) > 1:
            children.setdefault(int(fields[1]), []).append(int(entry))
    out: List[int] = []
    stack = [pid]
    while stack:
        for c in children.get(stack.pop(), []):
            out.append(c)
            stack.append(c)
    return out


# --------------------------------------------------------------------------
# Layer A - cgroup v2 quarantine
# --------------------------------------------------------------------------

def _root_disk_majmin() -> Optional[str]:
    """MAJ:MIN of the WHOLE disk backing / (io.max rejects partitions)."""
    st = os.stat("/")
    majmin = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
    sysdir = os.path.realpath(f"/sys/dev/block/{majmin}")
    if os.path.exists(os.path.join(sysdir, "partition")):
        parent = _read(os.path.join(os.path.dirname(sysdir), "dev"))
        return parent.strip() if parent else None
    return majmin


class CgroupQuarantine:
    def __init__(self, throttle: bool = True, freeze: bool = True,
                 cpu_max: str = DEFAULT_CPU_MAX, io_bps: int = DEFAULT_IO_BPS,
                 path: str = QUARANTINE_CGROUP):
        self.path = path
        self.rel = "/" + os.path.relpath(path, CGROUP_ROOT)
        # throttle=False/freeze=False still gives layers B/C the cgroup
        # membership they key on, without layer A's own effect - so each
        # layer can be measured in isolation.
        self.throttle = throttle
        self.freeze = freeze
        self.cpu_max = cpu_max
        self.io_bps = io_bps
        self.disk = None  # type: Optional[str]
        self._origin: Dict[int, str] = {}
        self._lock = threading.Lock()

    def ensure(self) -> int:
        """Creates/configures the quarantine cgroup. Returns its cgroup id
        (kernfs id == inode number on cgroup2 - what
        bpf_get_current_cgroup_id() returns for tasks inside it)."""
        os.makedirs(self.path, exist_ok=True)
        _write(f"{self.path}/cpu.max", self.cpu_max if self.throttle else "max")
        self.disk = _root_disk_majmin()
        if self.disk:
            bps = str(self.io_bps) if self.throttle else "max"
            _write(f"{self.path}/io.max", f"{self.disk} rbps={bps} wbps={bps}")
        # An empty cgroup is never left frozen between incidents.
        _write(f"{self.path}/cgroup.freeze", "0")
        return os.stat(self.path).st_ino

    def members(self) -> List[int]:
        raw = _read(f"{self.path}/cgroup.procs") or ""
        return [int(x) for x in raw.split()]

    def quarantine(self, pid: int) -> Dict[str, Any]:
        """Moves pid + every live descendant in, then freezes. Order is
        deliberate: the move alone already arms cpu.max/io.max and layer B,
        so the (signal-like, D-state-limited) freeze is the LAST step."""
        t0 = time.monotonic()
        moved, failed = [], []
        with self._lock:
            for p in [pid] + descendants(pid):
                origin = proc_cgroup(p)
                try:
                    _write(f"{self.path}/cgroup.procs", str(p))
                except OSError as exc:
                    failed.append({"pid": p, "error": str(exc)})
                    continue
                if origin is not None and origin != self.rel:
                    self._origin[p] = origin
                moved.append(p)
            t_moved = time.monotonic()
            if self.freeze and moved:
                _write(f"{self.path}/cgroup.freeze", "1")
        in_cgroup = proc_cgroup(pid) == self.rel
        return {
            "layer": "cgroup",
            "moved_pids": moved,
            "move_failures": failed,
            "pid_confirmed_in_quarantine": in_cgroup,
            "move_ms": round((t_moved - t0) * 1000, 2),
            "freeze_requested": self.freeze,
            "throttle": self.throttle,
            "cpu_max": _read(f"{self.path}/cpu.max"),
            "io_max": _read(f"{self.path}/io.max"),
        }

    def frozen(self) -> Optional[bool]:
        raw = _read(f"{self.path}/cgroup.events")
        if raw is None:
            return None
        for line in raw.splitlines():
            k, _, v = line.partition(" ")
            if k == "frozen":
                return v.strip() == "1"
        return None

    def release_all(self) -> List[int]:
        """Moves every member back to the cgroup it came from (root if that
        cgroup is gone). A process moved out of a frozen cgroup into an
        unfrozen one thaws immediately (kernel cgroup-v2 freezer
        semantics); the cgroup itself is then unfrozen for the next use."""
        released = []
        with self._lock:
            for p in self.members():
                origin = self._origin.pop(p, "/")
                target = os.path.join(CGROUP_ROOT, origin.lstrip("/"))
                if not os.path.isdir(target):
                    target = CGROUP_ROOT
                try:
                    _write(os.path.join(target, "cgroup.procs"), str(p))
                    released.append(p)
                except OSError as exc:
                    logging.error("quarantine release of pid=%s to %s failed: %s", p, target, exc)
                    try:
                        _write(f"{CGROUP_ROOT}/cgroup.procs", str(p))
                        released.append(p)
                    except OSError:
                        pass
            _write(f"{self.path}/cgroup.freeze", "0")
        return released

    def kill_members(self) -> List[int]:
        """Escalation. cgroup.kill exists from 5.14; fall back to SIGKILL
        per member. A fatal signal reaches a cgroup-frozen task (freezer
        docs), so no thaw is needed first."""
        killed = self.members()
        if os.path.exists(f"{self.path}/cgroup.kill"):
            _write(f"{self.path}/cgroup.kill", "1")
        else:
            for p in killed:
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
        return killed


# --------------------------------------------------------------------------
# Layer B - kprobe + bpf_override_return deny-write, pure ctypes
# --------------------------------------------------------------------------

DENY_SYSCALLS = (
    "write", "pwrite64", "writev", "pwritev", "pwritev2",
    "open", "openat", "openat2", "creat",
    "rename", "renameat", "renameat2", "unlink", "unlinkat",
    "truncate", "ftruncate", "fallocate",
    "copy_file_range", "sendfile64", "splice",
    "io_submit", "io_uring_enter",
)

_BPF_MAP_CREATE, _BPF_MAP_LOOKUP_ELEM, _BPF_PROG_LOAD = 0, 1, 5
_BPF_MAP_TYPE_ARRAY = 2
_BPF_PROG_TYPE_KPROBE = 2
_FN_MAP_LOOKUP_ELEM, _FN_OVERRIDE_RETURN, _FN_GET_CURRENT_CGROUP_ID = 1, 58, 80
_PERF_EVENT_IOC_ENABLE = 0x2400
_PERF_EVENT_IOC_SET_BPF = 0x40042408
_PERF_FLAG_FD_CLOEXEC = 8


def _insn(code: int, dst: int = 0, src: int = 0, off: int = 0, imm: int = 0) -> bytes:
    return struct.pack("<BBhi", code, (src << 4) | dst, off, imm)


def _ld_imm64(dst: int, value: int, src: int = 0) -> bytes:
    return (_insn(0x18, dst, src, 0, ctypes.c_int32(value & 0xFFFFFFFF).value)
            + _insn(0x00, 0, 0, 0, ctypes.c_int32((value >> 32) & 0xFFFFFFFF).value))


def build_deny_program(cgroup_id: int, map_fd: int, key: int) -> bytes:
    """r6=ctx; if current_cgroup_id()==cgroup_id { override_return(ctx,-EPERM);
    counters[key]+=1 }; return 0.   19 instructions, see module docstring."""
    p = b"".join([
        _insn(0xBF, 6, 1),                                   # 0  r6 = r1
        _insn(0x85, imm=_FN_GET_CURRENT_CGROUP_ID),          # 1  call
        _ld_imm64(1, cgroup_id),                             # 2,3 r1 = cgid
        _insn(0x5D, 0, 1, off=12),                           # 4  if r0 != r1 goto 17
        _insn(0xBF, 1, 6),                                   # 5  r1 = r6
        _insn(0xB7, 2, imm=-errno.EPERM),                    # 6  r2 = -EPERM
        _insn(0x85, imm=_FN_OVERRIDE_RETURN),                # 7  call
        _insn(0x62, 10, off=-4, imm=key),                    # 8  *(u32*)(r10-4) = key
        _insn(0xBF, 2, 10),                                  # 9  r2 = r10
        _insn(0x07, 2, imm=-4),                              # 10 r2 += -4
        _ld_imm64(1, map_fd, src=1),                         # 11,12 r1 = map
        _insn(0x85, imm=_FN_MAP_LOOKUP_ELEM),                # 13 call
        _insn(0x15, 0, off=2, imm=0),                        # 14 if r0 == 0 goto 17
        _insn(0xB7, 1, imm=1),                               # 15 r1 = 1
        _insn(0xDB, 0, 1, off=0, imm=0),                     # 16 lock *(u64*)(r0) += r1
        _insn(0xB7, 0, imm=0),                               # 17 r0 = 0
        _insn(0x95),                                         # 18 exit
    ])
    return p


def _bpf(cmd: int, attr: ctypes.Array) -> int:
    ret = _libc.syscall(_NR_BPF, cmd, ctypes.byref(attr), ctypes.sizeof(attr))
    if ret < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"bpf(cmd={cmd}): {os.strerror(e)}")
    return ret


class BpfWriteDeny:
    def __init__(self) -> None:
        self.map_fd = -1
        self.prog_fds: List[int] = []
        self.perf_fds: List[int] = []
        self.attached: List[str] = []
        self.failed: Dict[str, str] = {}

    def load(self, cgroup_id: int) -> Dict[str, Any]:
        attr = ctypes.create_string_buffer(128)
        struct.pack_into("<IIIII", attr, 0, _BPF_MAP_TYPE_ARRAY, 4, 8, len(DENY_SYSCALLS), 0)
        self.map_fd = _bpf(_BPF_MAP_CREATE, attr)

        kprobe_type = int(open("/sys/bus/event_source/devices/kprobe/type").read())
        license_buf = ctypes.create_string_buffer(b"GPL")
        log_buf = ctypes.create_string_buffer(65536)
        for key, name in enumerate(DENY_SYSCALLS):
            func = f"__x64_sys_{name}"
            try:
                code = build_deny_program(cgroup_id, self.map_fd, key)
                insns = ctypes.create_string_buffer(code, len(code))
                pattr = ctypes.create_string_buffer(128)
                struct.pack_into("<IIQQIIQII", pattr, 0,
                                 _BPF_PROG_TYPE_KPROBE, len(code) // 8,
                                 ctypes.addressof(insns), ctypes.addressof(license_buf),
                                 1, len(log_buf), ctypes.addressof(log_buf), 0, 0)
                struct.pack_into("16s", pattr, 48, b"airdr_deny")
                try:
                    prog_fd = _bpf(_BPF_PROG_LOAD, pattr)
                except OSError as exc:
                    raise OSError(exc.errno, f"{exc.strerror}; verifier: {log_buf.value.decode(errors='replace')[-400:]}")
                self.prog_fds.append(prog_fd)

                fname = ctypes.create_string_buffer(func.encode())
                pe = ctypes.create_string_buffer(128)
                # type, size, config(0=kprobe), ..., config1=kprobe_func ptr, config2=offset
                struct.pack_into("<IIQ", pe, 0, kprobe_type, 112, 0)
                struct.pack_into("<QQ", pe, 56, ctypes.addressof(fname), 0)
                pfd = _libc.syscall(_NR_PERF_EVENT_OPEN, pe, -1, 0, -1, _PERF_FLAG_FD_CLOEXEC)
                if pfd < 0:
                    e = ctypes.get_errno()
                    raise OSError(e, f"perf_event_open({func}): {os.strerror(e)}")
                self.perf_fds.append(pfd)
                for req, arg in ((_PERF_EVENT_IOC_SET_BPF, prog_fd), (_PERF_EVENT_IOC_ENABLE, 0)):
                    if _libc.ioctl(pfd, ctypes.c_ulong(req), ctypes.c_int(arg)) < 0:
                        e = ctypes.get_errno()
                        raise OSError(e, f"ioctl({func}, {hex(req)}): {os.strerror(e)}")
                self.attached.append(name)
            except OSError as exc:
                self.failed[name] = str(exc)
        return {"layer": "bpf", "cgroup_id": cgroup_id, "attached": self.attached, "failed": self.failed}

    def counters(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        if self.map_fd < 0:
            return out
        for key, name in enumerate(DENY_SYSCALLS):
            k = ctypes.c_uint32(key)
            v = ctypes.c_uint64(0)
            attr = ctypes.create_string_buffer(32)
            struct.pack_into("<IIQQ", attr, 0, self.map_fd, 0, ctypes.addressof(k), ctypes.addressof(v))
            try:
                _bpf(_BPF_MAP_LOOKUP_ELEM, attr)
            except OSError:
                continue
            if v.value:
                out[name] = v.value
        return out


# --------------------------------------------------------------------------
# Layer C - fanotify open-permission gate (armed only while quarantined)
# --------------------------------------------------------------------------

_FAN_CLOEXEC, _FAN_CLASS_CONTENT = 0x01, 0x04
_FAN_MARK_ADD, _FAN_MARK_REMOVE, _FAN_MARK_FILESYSTEM = 0x01, 0x02, 0x100
_FAN_OPEN_PERM = 0x00010000
_FAN_ALLOW, _FAN_DENY = 0x01, 0x02
_AT_FDCWD = -100
_EVENT_FMT = "<IBBHQii"
_EVENT_SIZE = struct.calcsize(_EVENT_FMT)


class FanotifyGate:
    def __init__(self, path: str = "/", cgroup_rel: str = "/airdr-quarantine") -> None:
        self.path = path
        self.cgroup_rel = cgroup_rel
        self.fd = -1
        self.armed = False
        self.denied = 0
        self.allowed = 0
        self._lock = threading.Lock()

    def start(self) -> Dict[str, Any]:
        fd = _libc.syscall(_NR_FANOTIFY_INIT, _FAN_CLOEXEC | _FAN_CLASS_CONTENT,
                           os.O_RDONLY | os.O_LARGEFILE | os.O_CLOEXEC)
        if fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, f"fanotify_init: {os.strerror(e)}")
        self.fd = fd
        threading.Thread(target=self._loop, name="fanotify-gate", daemon=True).start()
        return {"layer": "fanotify", "ready": True, "path": self.path}

    def _mark(self, flags: int) -> None:
        r = _libc.syscall(_NR_FANOTIFY_MARK, self.fd, flags | _FAN_MARK_FILESYSTEM,
                          ctypes.c_uint64(_FAN_OPEN_PERM), _AT_FDCWD, self.path.encode())
        if r < 0:
            e = ctypes.get_errno()
            raise OSError(e, f"fanotify_mark: {os.strerror(e)}")

    def arm(self) -> None:
        with self._lock:
            if not self.armed:
                self._mark(_FAN_MARK_ADD)
                self.armed = True

    def disarm(self) -> None:
        with self._lock:
            if self.armed:
                self._mark(_FAN_MARK_REMOVE)
                self.armed = False

    def _loop(self) -> None:
        # Never opens anything on self.path's filesystem: only /proc reads.
        while True:
            try:
                buf = os.read(self.fd, 4096 * _EVENT_SIZE)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                logging.error("fanotify read failed, gate stopped: %s", exc)
                return
            off = 0
            while off + _EVENT_SIZE <= len(buf):
                event_len, _v, _r, _ml, _mask, efd, pid = struct.unpack_from(_EVENT_FMT, buf, off)
                verdict = _FAN_DENY if proc_cgroup(pid) == self.cgroup_rel else _FAN_ALLOW
                try:
                    os.write(self.fd, struct.pack("<iI", efd, verdict))
                finally:
                    if efd >= 0:
                        os.close(efd)
                if verdict == _FAN_DENY:
                    self.denied += 1
                else:
                    self.allowed += 1
                off += event_len or _EVENT_SIZE


# --------------------------------------------------------------------------
# Measurement sampler
# --------------------------------------------------------------------------

def _io(pid: int) -> Dict[str, int]:
    raw = _read(f"/proc/{pid}/io") or ""
    out = {}
    for line in raw.splitlines():
        k, _, v = line.partition(":")
        if k in ("rchar", "wchar", "syscr", "syscw", "write_bytes", "read_bytes"):
            out[k] = int(v)
    return out


def _sig(pid: int) -> Dict[str, str]:
    raw = _read(f"/proc/{pid}/status") or ""
    return {k: v.strip() for k, _, v in (l.partition(":") for l in raw.splitlines())
            if k in ("SigPnd", "ShdPnd", "State", "Threads", "TracerPid")}


def tracer_info(pid: int) -> Optional[Dict[str, Any]]:
    """Who (if anyone) ptrace-traces pid. Needed because under
    plain SIGSTOP the real payload's leader entered 't' (ptrace stop, not
    'T') and resumed writing ~0.6s later with nothing pending - a tracer
    swallowing the stop is the leading explanation."""
    tp = _sig(pid).get("TracerPid")
    if not tp or tp == "0":
        return None
    t = int(tp)
    exe = None
    try:
        exe = os.readlink(f"/proc/{t}/exe")
    except OSError:
        pass
    cmd = (_read(f"/proc/{t}/cmdline") or "").replace("\0", " ").strip()
    fields = _stat_fields(f"/proc/{t}/stat")
    return {"tracer_pid": t, "exe": exe, "cmdline": cmd[:200],
            "tracer_ppid": int(fields[1]) if fields else None,
            "same_thread_group": proc_cgroup(t) is not None and os.path.exists(f"/proc/{pid}/task/{t}")}


def sample(pid: int, quarantine: Optional[CgroupQuarantine], bpf: Optional[BpfWriteDeny]) -> Optional[Dict[str, Any]]:
    leader = _stat_fields(f"/proc/{pid}/stat")
    if leader is None:
        return None
    states: Dict[str, int] = {}
    d_wchan: Dict[str, int] = {}
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except OSError:
        tids = []
    for tid in tids:
        f = _stat_fields(f"/proc/{pid}/task/{tid}/stat")
        if not f:
            continue
        states[f[0]] = states.get(f[0], 0) + 1
        if f[0] == "D":
            w = (_read(f"/proc/{pid}/task/{tid}/wchan") or "?").strip() or "?"
            d_wchan[w] = d_wchan.get(w, 0) + 1
    s: Dict[str, Any] = {
        "leader_state": leader[0],
        "thread_states": states,
        "cpu_ticks": int(leader[11]) + int(leader[12]),
        "io": _io(pid),
        "sig": _sig(pid),
        "descendants": len(descendants(pid)),
    }
    tr = tracer_info(pid)
    if tr:
        s["tracer"] = tr
    if d_wchan:
        s["d_wchan"] = d_wchan
    if quarantine is not None:
        s["cgroup_frozen"] = quarantine.frozen()
        s["in_quarantine"] = proc_cgroup(pid) == quarantine.rel
    if bpf is not None:
        s["bpf_denied"] = bpf.counters()
    return s


def measure(pid: int, seconds: float, interval: float,
            quarantine: Optional[CgroupQuarantine], bpf: Optional[BpfWriteDeny],
            fan: Optional[FanotifyGate], t0: float, pre: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Samples until `seconds` after t0 (containment start, monotonic).
    Returns the full series plus a summary whose headline is
    `writes_stopped_after_s`: the time after which wchar/syscw never
    increased again within the window (None = writes never stopped)."""
    series = []
    while True:
        now = time.monotonic() - t0
        s = sample(pid, quarantine, bpf)
        if s is None:
            series.append({"t": round(now, 3), "exited": True})
            break
        s["t"] = round(now, 3)
        series.append(s)
        if now >= seconds:
            break
        time.sleep(interval)

    live = [s for s in series if not s.get("exited")]
    last_change_t = 0.0
    for a, b in zip(live, live[1:]):
        if (b["io"].get("wchar"), b["io"].get("syscw")) != (a["io"].get("wchar"), a["io"].get("syscw")):
            last_change_t = b["t"]
    first, last = (live[0], live[-1]) if live else ({}, {})

    def delta(key: str, lo: float, hi: float) -> Optional[int]:
        pts = [s for s in live if lo <= s["t"] <= hi]
        if len(pts) < 2:
            return None
        return pts[-1]["io"].get(key, 0) - pts[0]["io"].get(key, 0)

    summary = {
        "samples": len(series),
        "exited_during_window": any(s.get("exited") for s in series),
        "writes_stopped_after_s": (last_change_t if live and live[-1]["t"] - last_change_t >= 1.0 else None),
        "wchar_delta_0_1s": delta("wchar", 0, 1.0),
        "wchar_delta_1s_end": delta("wchar", 1.0, seconds + 1),
        "syscw_delta_0_1s": delta("syscw", 0, 1.0),
        "syscw_delta_1s_end": delta("syscw", 1.0, seconds + 1),
        "cpu_ticks_delta_1s_end": (last.get("cpu_ticks", 0) - next((s["cpu_ticks"] for s in live if s["t"] >= 1.0), last.get("cpu_ticks", 0))) if live else None,
        "leader_state_first_last": [first.get("leader_state"), last.get("leader_state")],
        "thread_states_last": last.get("thread_states"),
        "ever_all_threads_stopped": any(set(s["thread_states"]) <= {"T", "t"} for s in live if s["thread_states"]),
        "cgroup_frozen_last": last.get("cgroup_frozen"),
        "bpf_denied_last": last.get("bpf_denied"),
        "fanotify_denied": fan.denied if fan else None,
        "ever_ptrace_stopped": any(s.get("leader_state") == "t" or "t" in (s.get("thread_states") or {}) for s in live),
        "tracers_seen": sorted({json.dumps(s["tracer"], sort_keys=True) for s in live if s.get("tracer")}),
        "pre_containment": pre,
    }
    return {"summary": summary, "series": series}


# --------------------------------------------------------------------------
# Self-test: proves each enabled layer against a synthetic writer, no malware
# --------------------------------------------------------------------------

def selftest(layers: List[str], seconds: float = 3.0) -> Dict[str, Any]:
    """Spawns a 4-thread synthetic writer (continuous small writes to a
    scratch file + periodic renames - the same shape as the real sample's
    write storm, nothing destructive), contains it with `layers`, measures,
    then releases and kills it. Used by setup_airdr_fast_local_watcher.yml's
    live verification step. Never touches anything outside /var/tmp."""
    import subprocess
    import sys
    writer = (
        "import os,threading,time\n"
        "d='/var/tmp/airdr_containment_selftest'; os.makedirs(d,exist_ok=True)\n"
        "def w(i):\n"
        " p=f'{d}/f{i}'; n=0\n"
        " while True:\n"
        "  try:\n"
        "   with open(p,'ab') as f:\n"
        "    for _ in range(64): f.write(os.urandom(4096)); f.flush(); os.fsync(f.fileno())\n"
        "   n+=1; os.rename(p,f'{p}.{n%2}'); os.rename(f'{p}.{n%2}',p)\n"
        "  except OSError: time.sleep(0.001)\n"
        "for i in range(4): threading.Thread(target=w,args=(i,),daemon=True).start()\n"
        "time.sleep(600)\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", writer])
    result: Dict[str, Any] = {"layers": layers, "pid": proc.pid}
    q = b = f = None
    try:
        time.sleep(1.0)
        pre = sample(proc.pid, None, None)
        q = CgroupQuarantine(throttle="cgroup" in layers, freeze="cgroup" in layers,
                             path=QUARANTINE_CGROUP + "-selftest")
        cgid = q.ensure()
        if "bpf" in layers:
            b = BpfWriteDeny()
            result["bpf_load"] = b.load(cgid)
        if "fanotify" in layers:
            f = FanotifyGate(cgroup_rel=q.rel)
            f.start()
        t0 = time.monotonic()
        if "signal" in layers:
            os.kill(proc.pid, signal.SIGSTOP)
        if any(l in layers for l in ("cgroup", "bpf", "fanotify")):
            result["quarantine"] = q.quarantine(proc.pid)
            if f:
                f.arm()
        result["measure"] = measure(proc.pid, seconds, 0.1, q, b, f, t0, pre)["summary"]
    finally:
        if f:
            f.disarm()
        if q:
            q.release_all()
        proc.kill()
        proc.wait()
        subprocess.run(["rm", "-rf", "/var/tmp/airdr_containment_selftest"], check=False)
        if q:
            try:
                os.rmdir(q.path)  # leave no self-test cgroup behind
            except OSError:
                pass
    return result


def _operator(cmd: str) -> Dict[str, Any]:
    """Operator verbs on the live quarantine cgroup: the watcher
    keeps pids frozen past the hold deadline (fail closed), so a human
    needs a way to decide. Runs as a separate process, so the watcher's
    in-memory origin map is not available: `release` moves pids to the root
    cgroup (their systemd slice is not restored - restart the owning unit if
    that matters). `kill` uses cgroup.kill (takes children too)."""
    q = CgroupQuarantine(throttle=False, freeze=False)
    if not os.path.isdir(q.path):
        return {"action": cmd, "error": f"{q.path} does not exist"}
    before = q.members()
    out: Dict[str, Any] = {"action": cmd, "members_before": before, "frozen": q.frozen()}
    if cmd == "release":
        out["released"] = q.release_all()
    elif cmd == "kill":
        out["killed"] = q.kill_members()
    out["members_after"] = q.members()
    return out


if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO)
    arg = sys.argv[1] if len(sys.argv) > 1 else "cgroup"
    if arg in ("list", "release", "kill"):
        print(json.dumps(_operator(arg), default=str))
    else:
        print(json.dumps(selftest(arg.split(",")), default=str))
