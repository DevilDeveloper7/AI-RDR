"""Async Falco -> Falcosidekick forwarder (AI-RDR).

Falco's own http_output is synchronous and shares Falco's single output
worker with every other output, so a slow Sidekick -> Kafka round trip
throttled ALL alert delivery (measured ~250-300 events/s; see
falco_file_tail.py). With http_output disabled, this service tails
Falco's JSON file_output and POSTs each event to the same Sidekick URL
Falco used, from a small worker pool. A Kafka slowdown now only delays
the ML path, never Falco itself or the local fast watcher.

Behaviour: starts at end of file (no replay of history on restart);
bounded queue - if it ever fills, the OLDEST queued events are dropped
and counted (Kafka/ML is the corroboration path, the fast watcher reads
the file itself); 3 attempts per event; stats logged every 10 s."""
from __future__ import annotations

import collections
import http.client
import json
import logging
import os
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import falco_file_tail  # noqa: E402

EVENTS_FILE = os.environ.get("FALCO_EVENTS_FILE", falco_file_tail.DEFAULT_PATH)
# 127.0.0.1, not "localhost", and one persistent keep-alive connection per
# worker: urllib resolves "localhost" on EVERY POST (an open() of
# /etc/hosts each time), which adds file-open syscalls that Falco itself
# then has to process - and that a host-wide audit rule would multiply into
# thousands of records per second.
SIDEKICK_URL = os.environ.get("SIDEKICK_URL", "http://127.0.0.1:2801/")
WORKERS = int(os.environ.get("FORWARDER_WORKERS", "8"))
QUEUE_MAX = int(os.environ.get("FORWARDER_QUEUE_MAX", "500000"))

_q: "collections.deque[bytes]" = collections.deque()
_cv = threading.Condition()
_stats = {"read": 0, "posted": 0, "failed": 0, "dropped": 0, "last_lag_s": None}
_stats_lock = threading.Lock()


def _bump(key: str, n: int = 1) -> None:
    with _stats_lock:
        _stats[key] += n


def _reader() -> None:
    for line in falco_file_tail.follow(EVENTS_FILE, start_at_end=True):
        if not line.startswith("{"):
            continue
        body = line.encode()
        with _cv:
            if len(_q) >= QUEUE_MAX:
                _q.popleft()
                _bump("dropped")
            _q.append(body)
            _cv.notify()
        _bump("read")


_u = urllib.parse.urlsplit(SIDEKICK_URL)
_HOST = (_u.hostname or "127.0.0.1").replace("localhost", "127.0.0.1")
_PORT = _u.port or 80
_PATH = _u.path or "/"
_HEADERS = {"Content-Type": "application/json", "User-Agent": "airdr-falco-forwarder",
            "Connection": "keep-alive"}


def _worker() -> None:
    conn = None
    while True:
        with _cv:
            while not _q:
                _cv.wait()
            body = _q.popleft()
        for attempt in range(3):
            try:
                if conn is None:
                    conn = http.client.HTTPConnection(_HOST, _PORT, timeout=5)
                conn.request("POST", _PATH, body=body, headers=_HEADERS)
                resp = conn.getresponse()
                resp.read()
                if resp.status >= 400:
                    raise OSError(f"HTTP {resp.status}")
                _bump("posted")
                try:
                    t = falco_file_tail.event_epoch(json.loads(body))
                    if t is not None:
                        with _stats_lock:
                            _stats["last_lag_s"] = round(time.time() - t, 3)
                except ValueError:
                    pass
                break
            except (http.client.HTTPException, OSError) as exc:
                if conn is not None:
                    conn.close()
                    conn = None
                if attempt == 2:
                    _bump("failed")
                    logging.warning("POST to %s failed 3x, dropping event: %s", SIDEKICK_URL, exc)
                else:
                    time.sleep(0.2 * (attempt + 1))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.info("forwarder started: file=%s url=%s workers=%d queue_max=%d",
                 EVENTS_FILE, SIDEKICK_URL, WORKERS, QUEUE_MAX)
    threading.Thread(target=_reader, daemon=True, name="reader").start()
    for i in range(WORKERS):
        threading.Thread(target=_worker, daemon=True, name=f"post-{i}").start()
    while True:
        time.sleep(10)
        with _stats_lock:
            s = dict(_stats)
        logging.info("FORWARDER_STATS %s", json.dumps({**s, "queued": len(_q)}))


if __name__ == "__main__":
    main()
