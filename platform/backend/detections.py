"""
DetectionStore - read access to every ML-scored window (ai-rdr-ml-
detections-*), not just the ones that happened to cross ARM's trigger
threshold. Task "detection feed endpoint" (B0.1, planning/dashboard-
implementation-task-breakdown.md): the dashboard's Alerts/Dashboard
screens need a real feed of every detection, which `GET /api/actions`
cannot provide - that endpoint only ever lists records ARM actually
acted on (medium/high/critical + honey-file), never the low-tier/no-
signal windows score_events() still produces and writes.

Mirrors `backend/arm.py`'s `ActionStore`/`InMemoryActionStore`/
`OpenSearchActionStore` triple exactly - one ABC, one process-local
default (also this module's test double, same "InMemory* IS the fake"
convention `InMemoryActionStore`'s own docstring establishes), one real
OpenSearch-backed implementation. Read-only by design: this store has no
`put()` at all - `backend/irdp/pipeline.py`'s `process_batch()` already
writes every detection via `EventWriter.write_ml_detection()`
(backend/irdp/writer.py); this module only ever reads what that path
already wrote, through a **separate, read-only-scoped credential**
(`ML_DETECTIONS_READ_OPENSEARCH_*` - see
planning/dashboard-implementation-task-breakdown.md's Open Decision
notes), never `irdp-writer`'s own write-capable one. Confirmed live
(2026-10-15) that `irdp-writer`'s credential genuinely cannot read this
index today ("no permissions for [indices:data/read/search]") - this
store's whole reason for existing, not a hypothetical.

**Pagination contract**: every `ai-rdr-ml-detections-*` document was,
until this same task, missing any timestamp field at all (confirmed live
against a real document - windowing.py's own relative-clock-only design
means `score_events()` never produces one). `process_batch()` now stamps
`"@timestamp"` at write time (see that module's own comment at the
stamping site) - `list()` below sorts/paginates on that field. Any
document written before this task shipped has no `"@timestamp"` and will
sort last / never surface via `before`-cursor pagination - a real,
disclosed limitation of historical data, not a bug in this store.
"""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


class DetectionStore(ABC):
    """Read-only seam for the full ML-detection feed.

    **Never-raise contract (load-bearing, not advisory - same wording as
    `ActionStore`'s/`ThreatIntelCache`'s own docstrings, built in from the
    start here rather than retrofitted)**: `list()` must never raise for
    an ordinary backend failure - connection error, timeout, a non-2xx
    response, or an unparseable body. It must return `[]` in every one of
    those cases, identical to "no detections yet" - a transient OpenSearch
    hiccup must degrade the dashboard's feed to empty, never 500 the
    whole page."""

    @abstractmethod
    def list(
        self, limit: int = 50, before: Optional[str] = None, host_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Returns up to `limit` detections, most recent first (by
        `@timestamp`). `before` (an ISO-8601 timestamp string, typically
        the last item's own `@timestamp` from a previous page) restricts
        results to strictly earlier than that - the dashboard's own
        "load more" cursor, not an inclusive boundary. `host_id` (task
        B0.2; planning/dashboard-implementation-task-breakdown.md) is an
        exact-match filter - the Dashboard screen's own Live Alert Feed
        table has a Host column, same filtering need the Alerts screen's
        own Host dropdown has for /api/actions."""
        raise NotImplementedError


class InMemoryDetectionStore(DetectionStore):
    """Default store: a process-local list, guarded by a lock. Same scale
    judgment call `InMemoryActionStore` already makes for ARM - fine here
    too, and this module's own test double (no separate Fake* class),
    matching that exact convention."""

    def __init__(self) -> None:
        self._detections: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def add(self, detection: Dict[str, Any]) -> None:
        """Test/local-dev helper - not part of the `DetectionStore`
        contract (this store has no `put()`, see module docstring), just
        how this particular implementation gets seeded."""
        with self._lock:
            self._detections.append(detection)

    def list(
        self, limit: int = 50, before: Optional[str] = None, host_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        with self._lock:
            candidates = [d for d in self._detections if "@timestamp" in d]
            if before is not None:
                candidates = [d for d in candidates if d["@timestamp"] < before]
            if host_id is not None:
                candidates = [d for d in candidates if d.get("host_id") == host_id]
            candidates.sort(key=lambda d: d["@timestamp"], reverse=True)
            return candidates[:limit]


class OpenSearchDetectionStore(DetectionStore):
    """Real implementation, backed by a dedicated **read-only** OpenSearch
    credential against `airdr-siem`'s indexer - see this module's own
    docstring for why a read-only credential is the whole point, not an
    incidental detail.

    Deliberately read-only itself (no `put()`/`write()` method exists on
    this class at all) - `backend/irdp/writer.py`'s `OpenSearchEventWriter`
    already owns writing to this same index pattern; duplicating that
    here would be a second, divergent way to write the same data."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 9200,
        index: str = "ai-rdr-ml-detections-*",
        verify_ssl: bool = False,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.index = index
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        # One long-lived Session, not a fresh connection per call - same
        # perf fix every other OpenSearch-backed store in this codebase
        # already applies (backend-wide latency audit, 2026-10-15).
        import requests  # lazy import - see every other Real*/OpenSearch* class's own convention

        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify_ssl

    def _url(self, path: str) -> str:
        return f"https://{self.host}:{self.port}/{path}"

    def list(
        self, limit: int = 50, before: Optional[str] = None, host_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        import requests  # lazy import - see __init__'s own convention

        # Combine whichever filters are actually present into one bool
        # query (task B0.2) - match_all only when neither is given, never
        # an empty/malformed bool clause.
        filters: List[Dict[str, Any]] = []
        if before is not None:
            filters.append({"range": {"@timestamp": {"lt": before}}})
        if host_id is not None:
            # host_id.keyword, not bare host_id - confirmed live against
            # the real index's dynamic mapping: host_id is mapped "text"
            # (analyzed) with a "keyword" sub-field for exact matches. A
            # term query against the analyzed field would silently return
            # nothing for any value containing characters the standard
            # analyzer would ever split on - checked, not assumed.
            filters.append({"term": {"host_id.keyword": host_id}})

        if not filters:
            query: Dict[str, Any] = {"match_all": {}}
        elif len(filters) == 1:
            query = filters[0]
        else:
            query = {"bool": {"filter": filters}}

        body = {
            "size": limit,
            "query": query,
            # unmapped_type/missing (real bug found live, 2026-10-15, the
            # very first deploy of this store - every document written
            # before this task shipped has no "@timestamp" field at all,
            # and OpenSearch's default sort-by-field behavior HARD FAILS
            # across any index where a field is entirely unmapped ("No
            # mapping found for [@timestamp] in order to sort on" -
            # confirmed directly against the real indexer, all 11
            # existing daily indices). unmapped_type tells OpenSearch how
            # to treat those shards instead of erroring; missing="_last"
            # then makes sure documents that genuinely lack @timestamp
            # sort after every real-timestamped one, never interleaved
            # with or ahead of them (also confirmed live, with a throwaway
            # probe document, not just read from documentation) - exactly
            # the ordering this store's module docstring already promises
            # for pre-this-task data.
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date", "missing": "_last"}}],
        }

        try:
            resp = self._session.post(
                self._url(f"{self.index}/_search"),
                timeout=self.timeout,
                json=body,
            )
        except requests.exceptions.Timeout:
            return []
        except requests.exceptions.RequestException:
            # Any other transport-level failure (DNS, connection refused,
            # TLS, etc.) - same never-raise discipline as every other
            # OpenSearch-backed store's list/get/all method.
            return []

        if resp.status_code >= 400:
            # No raise_for_status() here (that's exactly the bug this
            # project's ActionStore/ThreatIntelCache never-raise fixes
            # already corrected elsewhere) - a non-2xx response (401/403/
            # 500, a genuinely wrong/missing index, etc.) degrades to an
            # empty feed, not a crash.
            return []

        try:
            return [hit["_source"] for hit in resp.json()["hits"]["hits"]]
        except (ValueError, KeyError, TypeError):
            # 2xx but an unparseable/unexpected body shape - still a
            # failure, not a crash.
            return []
