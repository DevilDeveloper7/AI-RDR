"""
EventWriter - the abstraction pipeline.run_once() writes its 4 document
shapes through (analogous to WazuhEventSource/HostController: one ABC, one
real implementation stubbed for OpenSearch, and a fake used by every test -
see backend/tests/fakes.FakeEventWriter).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, Optional


class EventWriter(ABC):
    """Four write methods, one per document shape run_once() produces -
    kept as explicit methods rather than one generic `write(index, doc)`
    so callers/tests can't accidentally target the wrong index by passing a
    typo'd string; the index name for each shape is this class's own
    responsibility, not the caller's.

    `flush()` is a concrete, default-no-op hook (not abstract): a writer
    that sends each document immediately (e.g. `FakeEventWriter`, every
    existing caller/test before the bulk-write fix below) needs nothing
    here. `OpenSearchEventWriter` overrides it - real-world finding,
    2026-10-15 demo rehearsal: with one `requests.post()` per document and
    up to 3-4 documents per raw event, a single `run_once()` poll was
    measured taking 30+ seconds even on a quiet host, far exceeding the
    poll interval itself - CPU/RAM were never the bottleneck, sequential
    HTTP round-trips were. `pipeline.run_once()` calls `writer.flush()`
    exactly once, after every write_* call for the batch has already
    buffered its document, so a caller writing through any `EventWriter`
    (fake or real) must always call `flush()` at the end of a batch -
    skipping it would silently lose every buffered-but-unflushed document
    for a buffering writer."""

    @abstractmethod
    def write_raw_wazuh_log(self, doc: Dict[str, Any]) -> None:
        """Write (or, for a buffering writer, buffer) one
        ai-rdr-raw-wazuh-logs-* shaped document."""

    @abstractmethod
    def write_fs_event(self, doc: Dict[str, Any]) -> None:
        """Write (or buffer) one ai-rdr-fs-events-* shaped document."""

    @abstractmethod
    def write_normalized_event(self, doc: Dict[str, Any]) -> None:
        """Write (or buffer) one ai-rdr-normalized-events-* shaped document."""

    @abstractmethod
    def write_ml_detection(self, doc: Dict[str, Any]) -> None:
        """Write (or buffer) one ai-rdr-ml-detections-* shaped document
        (backend/ml_scoring.py's score_events() output - task 4.2, live ML
        inference)."""

    def flush(self) -> None:
        """Send every document buffered since the last flush. Default
        no-op - only a buffering writer (OpenSearchEventWriter) needs to
        override this; an immediate-write writer (FakeEventWriter) has
        nothing to flush."""


class OpenSearchEventWriter(EventWriter):
    """Real implementation, backed by the OpenSearch `_bulk` REST API
    against `airdr-siem`'s indexer.

    **Buffers, does not write immediately** (changed 2026-10-15 - see
    `EventWriter.flush()`'s own docstring for the real measured regression
    this fixes): each `write_*` call appends `(index_name, doc)` to an
    in-memory list; nothing reaches the network until `flush()` builds one
    NDJSON bulk request body (one `{"index": {"_index": ...}}` action line
    plus one source line per buffered document) and POSTs it in a single
    HTTP call, then clears the buffer. A batch of, say, 150 raw events that
    previously meant 150-450+ sequential `requests.post()` calls (one per
    document, one per document shape) now means exactly one `_bulk` call
    for the whole batch, however many documents it contains.

    **Still raises on failure**, matching this class's original behavior
    (unlike the newer never-raise stores - `OpenSearchActionStore` predates
    that convention too, see its own docstring): `flush()` calls
    `resp.raise_for_status()` for a fully-failed HTTP call, and additionally
    raises `OpenSearchBulkWriteError` if the bulk response's own top-level
    `errors: true` flag is set - the HTTP call can return 200 while
    individual items inside it still failed (OpenSearch's own bulk API
    contract), and silently treating that as success would hide real
    partial write failures.

    Index names are parameterized (not hardcoded) so a later phase can point
    this at whatever the real deployed index-template names turn out to be
    without editing this file.
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 9200,
        verify_ssl: bool = False,
        raw_wazuh_index_prefix: str = "ai-rdr-raw-wazuh-logs",
        fs_events_index_prefix: str = "ai-rdr-fs-events",
        normalized_index_prefix: str = "ai-rdr-normalized-events",
        ml_detections_index_prefix: str = "ai-rdr-ml-detections",
        timeout: float = 30.0,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.verify_ssl = verify_ssl
        self.raw_wazuh_index_prefix = raw_wazuh_index_prefix
        self.fs_events_index_prefix = fs_events_index_prefix
        self.normalized_index_prefix = normalized_index_prefix
        self.ml_detections_index_prefix = ml_detections_index_prefix
        self.timeout = timeout
        self._buffer: list[tuple[str, Dict[str, Any], Optional[str]]] = []
        # Real perf fix (backend-wide latency audit, 2026-10-15): matters
        # most for this class's event-driven-push use (backend/app.py's
        # `_default_event_writer()` constructs ONE long-lived instance
        # reused across every `/api/ingest/raw-alert` request for the
        # life of the process) - IRDP's own oneshot poll process only ever
        # calls flush() once per invocation, so it sees no benefit, but
        # costs nothing either. See OpenSearchActionStore.__init__'s own
        # comment for the full connection-pooling reasoning.
        import requests  # lazy import - see event_source.RealWazuhEventSource

        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify_ssl

    def _index_name(self, prefix: str) -> str:
        import datetime

        # Daily-rotating index, matching the `-*` index-pattern convention
        # every ai-rdr-* name in the data dictionary uses.
        today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y.%m.%d")
        return f"{prefix}-{today}"

    def _buffer_doc(self, prefix: str, doc: Dict[str, Any], doc_id: Optional[str] = None) -> None:
        self._buffer.append((self._index_name(prefix), doc, doc_id))

    def write_raw_wazuh_log(self, doc: Dict[str, Any]) -> None:
        self._buffer_doc(self.raw_wazuh_index_prefix, doc)

    def write_fs_event(self, doc: Dict[str, Any]) -> None:
        self._buffer_doc(self.fs_events_index_prefix, doc)

    def write_normalized_event(self, doc: Dict[str, Any]) -> None:
        self._buffer_doc(self.normalized_index_prefix, doc)

    def write_ml_detection(self, doc: Dict[str, Any]) -> None:
        # Explicit `_id` (task "async M2 enrichment", 2026-11-15) - every
        # detection pipeline.py writes already carries a `detection_id`
        # (stamped once, at first-write time). Passing it as OpenSearch's
        # own document `_id` makes a LATER call to this same method, for the
        # SAME detection_id (pipeline.py's own M2-enrichment follow-up write,
        # once M2's async scoring resolves), a genuine upsert - OpenSearch's
        # `index` bulk action is create-or-REPLACE by design when `_id` is
        # given, never a duplicate - instead of the auto-generated-id
        # behavior every other write_* method here still uses, which would
        # have created a second, duplicate document. A doc missing
        # detection_id (not a real pipeline.py caller today, but not assumed
        # impossible) falls back to that same auto-generated-id behavior.
        self._buffer_doc(self.ml_detections_index_prefix, doc, doc_id=doc.get("detection_id"))

    def flush(self) -> None:
        import json

        if not self._buffer:
            return

        lines = []
        for index_name, doc, doc_id in self._buffer:
            action: Dict[str, Any] = {"_index": index_name}
            if doc_id is not None:
                action["_id"] = doc_id
            lines.append(json.dumps({"index": action}))
            lines.append(json.dumps(doc, default=str))
        body = "\n".join(lines) + "\n"

        url = f"https://{self.host}:{self.port}/_bulk"
        resp = self._session.post(
            url,
            data=body,
            headers={"Content-Type": "application/x-ndjson"},
            timeout=self.timeout,
        )
        resp.raise_for_status()

        result = resp.json()
        if result.get("errors"):
            failed = [
                item["index"]
                for item in result.get("items", [])
                if "index" in item and item["index"].get("status", 200) >= 300
            ]
            raise OpenSearchBulkWriteError(
                f"_bulk write reported errors: {len(failed)}/{len(self._buffer)} items failed "
                f"(first failure: {failed[0] if failed else 'unknown'})"
            )

        self._buffer = []


class OpenSearchBulkWriteError(Exception):
    """Raised by `OpenSearchEventWriter.flush()` when the OpenSearch `_bulk`
    API returns HTTP 200 (the call itself succeeded) but its own `errors:
    true` flag shows at least one buffered document failed to index - the
    one failure mode a bare `raise_for_status()` can never catch, since the
    bulk endpoint's HTTP status reflects the request as a whole, not each
    item inside it."""
