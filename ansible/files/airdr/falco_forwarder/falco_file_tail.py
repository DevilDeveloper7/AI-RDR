"""Shared reader for Falco's JSON file_output (/var/log/falco/falco_events.json).

Why this exists: Falco 0.45 hands every alert to
every enabled output in turn on ONE output worker. With syslog_output
(-> journald) and http_output (-> Falcosidekick -> Kafka, synchronous
acks) enabled, that worker drained ~250-300 events/s while a real
ransomware sample in the lab produced ~1,400/s - the fast watcher, reading the journal,
was consuming a backlog ~60 s deep and tripped +60..110 s after exec even
though Falco itself saw the payload at +0.85 s.

The fix keeps only file_output on Falco's hot path (a page-cache append)
and makes every consumer read the file directly:
  * follow(): tail -F semantics for the fast watcher and the forwarder -
    survives logrotate copytruncate (size shrinks) and replace (inode
    changes); never returns.
  * read_since(): bounded backwards scan for a recent time window, for
    the M3 watcher's Falco correlation lookup (replaces journalctl --since).

Stdlib only (airdr-target has no package egress)."""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, Iterator, List, Optional

DEFAULT_PATH = "/var/log/falco/falco_events.json"


def follow(path: str = DEFAULT_PATH, start_at_end: bool = True,
           idle_sleep: float = 0.002) -> Iterator[str]:
    """Yields complete lines (str, newline stripped) appended to `path`."""
    f = None
    ino = None
    buf = b""
    first_open = True
    while True:
        if f is None:
            try:
                f = open(path, "rb")
            except FileNotFoundError:
                time.sleep(0.5)
                continue
            ino = os.fstat(f.fileno()).st_ino
            if first_open and start_at_end:
                f.seek(0, os.SEEK_END)
            first_open = False
            buf = b""
        chunk = f.readline()
        if chunk:
            buf += chunk
            if buf.endswith(b"\n"):
                line, buf = buf, b""
                yield line.decode("utf-8", "replace").rstrip("\n")
            continue
        # EOF: rotated (new inode) or truncated (copytruncate)?
        try:
            st = os.stat(path)
        except FileNotFoundError:
            st = None
        if st is None or st.st_ino != ino:
            f.close()
            f = None
            continue
        if st.st_size < f.tell():
            f.seek(0)
            buf = b""
            continue
        time.sleep(idle_sleep)


def event_epoch(event: Dict[str, Any]) -> Optional[float]:
    """Event time in epoch seconds: output_fields evt.time (ns int) when
    present, else the top-level RFC3339 `time` (ns fraction + Z, parsed
    by hand - Python 3.10 fromisoformat rejects both)."""
    ns = (event.get("output_fields") or {}).get("evt.time")
    if isinstance(ns, (int, float)):
        return ns / 1e9
    raw = event.get("time")
    if not isinstance(raw, str):
        return None
    from datetime import datetime
    ts = raw.strip()
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    m = re.match(r"^(.*T\d\d:\d\d:\d\d)(?:\.(\d+))?(.*)$", ts)
    if m:
        frac = (m.group(2) or "")[:6]
        ts = m.group(1) + ("." + frac if frac else "") + m.group(3)
    try:
        return datetime.fromisoformat(ts).timestamp()
    except ValueError:
        return None


def read_since(since_epoch: float, path: str = DEFAULT_PATH,
               step: int = 4 << 20, max_bytes: int = 64 << 20) -> List[Dict[str, Any]]:
    """Parsed events with event time >= since_epoch, oldest first. Scans
    backwards from EOF in growing steps until it reaches an event older
    than since_epoch, the start of the file, or max_bytes."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return []
    span = min(step, size)
    while True:
        start = size - span
        with open(path, "rb") as f:
            f.seek(start)
            data = f.read(span)
        lines = data.split(b"\n")
        if start > 0:
            lines = lines[1:]  # first line is partial
        events = []
        oldest = None
        for raw in lines:
            raw = raw.strip()
            if not raw.startswith(b"{"):
                continue
            try:
                ev = json.loads(raw)
            except ValueError:
                continue
            t = event_epoch(ev)
            if t is None:
                continue
            if oldest is None or t < oldest:
                oldest = t
            if t >= since_epoch:
                events.append(ev)
        if start == 0 or span >= max_bytes or (oldest is not None and oldest < since_epoch):
            return events
        span = min(span * 2, size, max_bytes)
