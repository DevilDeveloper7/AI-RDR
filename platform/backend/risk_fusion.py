"""
Risk Fusion Engine (task 4.4; planning/risk-fusion-spec.md).

Fuses ML anomaly score (backend/ml_scoring.py, task 4.2 - real, live) and
IBM X-Force threat-intel reputation (task 4.3 - not built yet, only the seam
exists here) into the single `risk_tier` ARM's already-live
`POST /api/arm/trigger` endpoint expects (backend/arm.py's `select_playbook`).

**Scope boundary (read planning/risk-fusion-spec.md's "real scope boundary"
section for the full reasoning, not re-derived here)**: honey-file triggers
bypass Risk Fusion entirely - `backend/arm.py`'s `select_playbook()` already
special-cases `honeyfile_triggered`/`"honeyfile" in signals` before ever
looking at `risk_tier`. So `honey_file_triggered` below is accepted only to
populate the dashboard's display-only Honey-File signal slot - it is never
read by the risk_tier computation itself. Don't let that leak; see `fuse()`'s
own docstring and `test_risk_fusion.py`'s explicit guarantee test.

Layout mirrors `backend/host_controller.py` / `backend/irdp/event_source.py` /
`backend/irdp/writer.py`'s established pattern: one ABC, one real
implementation that is importable/instantiable with no live infra (never
exercised live in this phase - no X-Force API key, no live ARM endpoint), and
one fake used by every test (`backend.tests.fakes.FakeThreatIntelClient`,
`FakeTriggerSender` below).

**Phase A only**: this module is not wired into IRDP's `run_once()` and never
makes a real HTTP call in this phase - both explicitly deferred to Phase B
(see the spec's "Explicitly out of scope" section).
"""

from __future__ import annotations

import json
import statistics
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from pipeline.training.model import DEFAULT_THRESHOLD

# risk_tier values that warrant notifying ARM at all - "low" is ARM's own
# `logged_only` case (select_playbook() returns None for it, Table 6.4.1a's
# "Low has no playbook"), so a low-tier fused result should never reach
# ARM's /api/arm/trigger in the first place. Kept as a module-level constant,
# not a magic set duplicated at each call site.
ARM_NOTIFIABLE_TIERS = frozenset({"medium", "high", "critical"})


# ---------------------------------------------------------------------------
# Threat-intel client seam (mirrors WazuhEventSource/HostController exactly)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ThreatIntelResult:
    """One threat-intel lookup outcome. Deliberately minimal - just enough
    for `fuse()`'s corroboration table and the dashboard's Threat-Intel
    signal slot to work with.

    matched   - True iff at least one submitted indicator came back
                known-bad. False (not None) is the normal "checked, clean"
                result; a lookup that could not be performed at all (e.g. no
                indicators to check) should also produce matched=False, not
                a third tri-state value - `fuse()` treats "no match" and
                "nothing to check" identically per the spec's corroboration
                table (both fall through to the no-match rows).
    indicator - the specific matched indicator (IP/hash/domain/etc.), for
                the dashboard note and the ARM payload's `indicator` field.
                None when matched is False.
    source    - free-text provenance of the result, e.g. "xforce" for a real
                lookup or "fake" for test fixtures - never used for control
                flow, just for audit/debugging.
    raw       - optional passthrough of whatever raw response backed this
                result (e.g. X-Force's own JSON), kept only for debugging/
                audit; never read by `fuse()`.
    """

    matched: bool
    indicator: Optional[str] = None
    source: str = "unknown"
    raw: Optional[Dict[str, Any]] = None


class ThreatIntelClient(ABC):
    """Abstract threat-intel lookup, mirroring `HostController`'s/
    `WazuhEventSource`'s pattern exactly: one ABC, one real stub
    (`RealXForceClient`, parameterized but never exercised live here), one
    fake for tests (`backend.tests.fakes.FakeThreatIntelClient`)."""

    @abstractmethod
    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        """`indicators` is a free-form dict of whatever candidate
        IOCs are available for this entity (e.g. `{"ip": "1.2.3.4", "hash":
        "..."}`) - callers pass only the keys they actually have; a real
        client is free to check any subset it understands. Must return a
        `ThreatIntelResult`, never raise for an ordinary "no match" (only for
        a genuine transport/auth failure)."""


class RealXForceClient(ThreatIntelClient):
    """Stub real implementation - would POST to IBM X-Force Exchange's
    reputation API (`https://api.xforce.ibmcloud.com/...`) using HTTP basic
    auth (API key/password pair, per X-Force's own auth scheme). Task 4.3
    (IBM X-Force integration) does not exist yet - no credentials, no
    request/response shape has been verified against the real API. This
    class exists only as the seam that task will fill in: constructing it is
    always safe (no network call happens until `lookup()` runs), matching
    `RealWazuhEventSource`/`OpenSearchEventWriter`'s own convention. Never
    exercised live in this phase - no API key is available or assumed (task
    instructions)."""

    def __init__(
        self,
        host: str = "api.xforce.ibmcloud.com",
        api_key: str = "",
        api_password: str = "",
        verify_ssl: bool = True,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.api_key = api_key
        self.api_password = api_password
        self.verify_ssl = verify_ssl
        self.timeout = timeout

    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        import requests  # lazy import - see event_source.RealWazuhEventSource's
        # own convention; keeps this module importable with no network deps
        # installed/reachable.

        ip = indicators.get("ip")
        file_hash = indicators.get("hash")
        if ip:
            url = f"https://{self.host}/ipr/{ip}"
        elif file_hash:
            url = f"https://{self.host}/malware/{file_hash}"
        else:
            return ThreatIntelResult(matched=False, source="xforce")

        resp = requests.get(
            url,
            auth=(self.api_key, self.api_password),
            verify=self.verify_ssl,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        body = resp.json()
        # Plausible X-Force response shape (ip reputation carries a "score"
        # 1-10, malware lookup carries "malware": {...} when known) - not
        # verified against a live call, same disclosed-not-proven status as
        # RealWazuhEventSource's request/response mapping. Task 4.3 should
        # verify/adjust this against a real key before relying on it.
        matched = bool(body.get("malware")) or float(body.get("score", 0)) >= 5
        return ThreatIntelResult(
            matched=matched, indicator=ip or file_hash, source="xforce", raw=body
        )


class RealVirusTotalClient(ThreatIntelClient):
    """Real, schema-verified implementation (task 4.3; see
    planning/threat-intel-spec.md's "Real, disclosed deviation from the
    SDD/SRS" section for why this - not `RealXForceClient` - is the live
    default once a real API key exists). IBM X-Force Exchange's free tier is
    confirmed gone (checked directly against IBM's own current API docs,
    not assumed); this project's contingency plan (quoted verbatim from the
    SRS's own risk register) names VirusTotal explicitly as the fallback.

    Hits VirusTotal's public API v3 (`https://www.virustotal.com/api/v3`):
    `GET /ip_addresses/{ip}` or `GET /files/{hash}`, auth via the `x-apikey`
    header (not HTTP Basic, unlike X-Force). Schema verified directly
    against `https://virustotal.readme.io/reference/ip-object` and
    `.../reference/files` before writing this - not carried forward as an
    assumption the way `RealXForceClient`'s own `score`/`malware` guess was.

    Constructing this class is always safe (no network call until
    `lookup()` runs) - same convention as every other real class in this
    codebase (`RealXForceClient`, `RealWazuhEventSource`,
    `OpenSearchEventWriter`, etc.).

    **Matched decision (disclosed judgment call - no official VT threshold
    exists for this)**: `last_analysis_stats.malicious >= 1` - at least one
    AV engine flags the indicator. Maps most directly onto Table 6.4.1a's
    "X-Force known-bad indicator" language (any positive hit, not a tuned
    confidence band). Revisit with real false-positive data later (task
    3.5), same disclosed-not-final status as `DEFAULT_THRESHOLD` itself.

    **Field-mapping gap (disclosed)**: VirusTotal's shape doesn't map 1:1
    onto the SDD's `ai-rdr-threat-intel-*` field names (`xforce_score`,
    `malware_family`, `threat_category` were named after X-Force's own
    fields, before this substitution was known to be needed). Rather than
    invent new field names and touch the already-defined data dictionary,
    this class stores VT's real values under those same SDD-named fields,
    inside `ThreatIntelResult.raw` (never read by `fuse()`, only by
    `CachedThreatIntelClient`/`OpenSearchThreatIntelCache` below and by the
    dashboard/audit trail):
      - `xforce_score` <- the vendor-malicious-count (`last_analysis_stats
        .malicious`), NOT `reputation` - documented choice, not the only
        possible one; picked because it is the same number the match
        decision itself is based on, so the two can never disagree.
      - `malware_family` <- `popular_threat_classification
        .suggested_threat_label` when present; VT's docs commonly describe
        this field but it was **not independently confirmed against a real
        response in this pass** (ip lookups don't have it at all - hash-only
        field), so this falls back to `attributes.type_description` when
        absent, exactly as the spec instructs, rather than silently
        assuming the preferred field always exists.
      - `threat_category` <- `attributes.tags` when non-empty, else
        `attributes.type_description`.

    **Never raises for an ordinary failure** (matches `ThreatIntelClient
    .lookup()`'s own documented contract): a timeout, a connection error, a
    non-2xx response (429 most importantly, VT's free/Public tier limit is
    4 req/min, 500/day), or an unparseable body are all caught and turned
    into `ThreatIntelResult(matched=False, source="virustotal", raw=
    {"lookup_status": ...})` instead of propagating - this is what actually
    satisfies the SRS's AVAIL-1.2 degraded-mode requirement, not just an
    assumption that nothing ever fails.
    """

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str = "", timeout: float = 3.0) -> None:
        self.api_key = api_key
        # 3-second timeout - same number the SDD's own X-Force design
        # called for ("asynchronous IBM X-Force worker with 3-second lookup
        # timeout"), carried over verbatim for VirusTotal per the spec.
        self.timeout = timeout
        # Real perf fix (backend-wide latency audit, 2026-10-15) - this is
        # the project's own REAL, live threat-intel client (RealXForceClient
        # above is a never-exercised stub, not touched by this audit): one
        # `Session` per client instance for HTTP keep-alive/connection
        # pooling, same reasoning as every OpenSearch store's own fix.
        import requests  # lazy import - see RealXForceClient's own convention

        self._session = requests.Session()
        self._session.headers["x-apikey"] = api_key

    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        ip = indicators.get("ip")
        file_hash = indicators.get("hash")
        if ip:
            url = f"{self.BASE_URL}/ip_addresses/{ip}"
        elif file_hash:
            url = f"{self.BASE_URL}/files/{file_hash}"
        else:
            # No indicators to check at all - no HTTP call made, mirrors
            # RealXForceClient's own short-circuit exactly.
            return ThreatIntelResult(matched=False, source="virustotal")

        indicator = ip or file_hash

        import requests  # lazy import - see RealXForceClient's own convention

        try:
            resp = self._session.get(
                url,
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout:
            return ThreatIntelResult(
                matched=False, source="virustotal", raw={"lookup_status": "timeout"}
            )
        except requests.exceptions.RequestException:
            # Any other transport-level failure (DNS, connection refused,
            # TLS, etc.) - degraded mode, not a crash.
            return ThreatIntelResult(
                matched=False, source="virustotal", raw={"lookup_status": "failed"}
            )

        if resp.status_code == 429:
            return ThreatIntelResult(
                matched=False, source="virustotal", raw={"lookup_status": "rate_limited"}
            )
        if resp.status_code >= 400:
            return ThreatIntelResult(
                matched=False, source="virustotal", raw={"lookup_status": "failed"}
            )

        try:
            body = resp.json()
            attributes = body["data"]["attributes"]
            stats = attributes.get("last_analysis_stats") or {}
            malicious_count = int(stats.get("malicious") or 0)
        except (ValueError, KeyError, TypeError):
            # 2xx but an unparseable/unexpected body shape - still a
            # failure, not a crash.
            return ThreatIntelResult(
                matched=False, source="virustotal", raw={"lookup_status": "failed"}
            )

        matched = malicious_count >= 1

        malware_family = attributes.get("popular_threat_classification", {})
        if isinstance(malware_family, dict):
            malware_family = malware_family.get("suggested_threat_label")
        if not malware_family:
            malware_family = attributes.get("type_description")

        threat_category = attributes.get("tags") or attributes.get("type_description")

        return ThreatIntelResult(
            matched=matched,
            # Always set (matching RealXForceClient's own convention) -
            # fuse() itself already nulls this out when matched is False
            # (`indicator = ... if (threat_intel_result and matched) else
            # None`), so setting it unconditionally here is harmless there
            # and keeps the checked-but-clean indicator available to the
            # cache/dashboard/audit trail.
            indicator=indicator,
            source="virustotal",
            raw={
                "lookup_status": "ok",
                "xforce_score": malicious_count,
                "malware_family": malware_family,
                "threat_category": threat_category,
                "last_analysis_stats": stats,
            },
        )


class NullThreatIntelClient(ThreatIntelClient):
    """Real, no-op `ThreatIntelClient` implementation - a genuine
    implementation of the ABC (not a bypass of it), used as the live default
    for as long as task 4.3 (IBM X-Force) doesn't exist. Always returns an
    unmatched result regardless of what indicators are passed, so every real
    fused trigger produced through this client is capped at `risk_tier:
    "medium"` (the `fuse()` corroboration table's no-threat-intel-match
    rows) - expected, not a bug. Swapping in `RealXForceClient` later needs
    zero pipeline changes: same constructor-is-always-safe convention, same
    `lookup()` contract."""

    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        return ThreatIntelResult(matched=False, source="none configured")


# ---------------------------------------------------------------------------
# Threat-intel caching layer (task 4.3; planning/threat-intel-spec.md's
# "A caching layer" section). Load-bearing, not optional: VirusTotal's
# free/Public tier allows only 4 requests/minute, 500/day - tighter than
# the IBM X-Force free tier the SDD originally assumed - while IRDP's
# run_once() (backend/irdp/pipeline.py) polls every 30s, so a busy window
# with no cache could burn the whole daily quota in minutes. Mirrors
# `backend.irdp.checkpoint.CheckpointStore`'s exact pattern: one ABC, one
# in-memory fake for tests, one real OpenSearch-backed implementation never
# exercised live in this phase.
# ---------------------------------------------------------------------------


class ThreatIntelCache(ABC):
    """Abstract cache for `ThreatIntelResult`s, keyed by (ioc_type,
    ioc_value) - e.g. ("ip", "1.2.3.4") or ("hash", "deadbeef...") - matching
    the same two indicator kinds `ThreatIntelClient.lookup()` already
    understands.

    **Never-raise contract (load-bearing, not advisory)**: both `get()` and
    `put()` must never raise for an ordinary cache-backend failure -
    connection error, timeout, a non-2xx/404 response, or an unparseable
    body. `get()` must return `None` in those cases, identical to a clean
    cache miss (same as an expired entry). `put()` must silently no-op in
    those cases - losing a cache write is low-stakes (the next lookup just
    hits the real API again), so it must never be allowed to propagate and
    take down a caller's whole batch. Any real implementation (see
    `OpenSearchThreatIntelCache`) must catch these failure categories
    explicitly, mirroring `RealVirusTotalClient.lookup()`'s own never-raise
    discipline - not just trust that nothing ever fails."""

    @abstractmethod
    def get(self, ioc_type: str, ioc_value: str) -> Optional[ThreatIntelResult]:
        """Return the cached result for (ioc_type, ioc_value), or `None` on
        a miss - including an *expired* entry or an ordinary backend failure
        (connection error, timeout, non-2xx/404 response, unparseable body),
        which must all behave exactly like a miss (never raise, never
        return stale data)."""

    @abstractmethod
    def put(self, ioc_type: str, ioc_value: str, result: ThreatIntelResult, ttl_seconds: float) -> None:
        """Store `result` for (ioc_type, ioc_value), to be treated as a
        miss again once `ttl_seconds` have elapsed. Must silently no-op (not
        raise) on an ordinary backend failure (connection error, timeout,
        non-2xx response, unparseable body) - a lost cache write is not a
        caller-visible failure."""


class InMemoryThreatIntelCache(ThreatIntelCache):
    """Default cache for tests - no filesystem/network access, state lives
    only as long as the Python object does. Mirrors `InMemoryCheckpointStore`
    exactly (dict-backed, nothing fancier needed at this scale) - plus a
    lock (real gap found in backend-wide latency audit, 2026-10-15, same
    sweep that fixed `InMemoryCaseStore`'s missing one): not reachable from
    any live, multi-threaded path in `backend/app.py` today (no route wires
    a `CachedThreatIntelClient` yet), but cheap to close now rather than
    leave as a trap for whoever wires one in later."""

    def __init__(self) -> None:
        self._data: Dict[Tuple[str, str], Tuple[ThreatIntelResult, float]] = {}
        self._lock = threading.Lock()

    def get(self, ioc_type: str, ioc_value: str) -> Optional[ThreatIntelResult]:
        with self._lock:
            entry = self._data.get((ioc_type, ioc_value))
            if entry is None:
                return None
            result, expires_at = entry
            if time.time() >= expires_at:
                # Expired - treat exactly like a miss. Also drop the stale
                # entry so a long-lived process doesn't accumulate dead rows
                # forever (not strictly required by the ABC contract, just
                # good hygiene for the in-memory case).
                del self._data[(ioc_type, ioc_value)]
                return None
            return result

    def put(self, ioc_type: str, ioc_value: str, result: ThreatIntelResult, ttl_seconds: float) -> None:
        with self._lock:
            self._data[(ioc_type, ioc_value)] = (result, time.time() + ttl_seconds)


class OpenSearchThreatIntelCache(ThreatIntelCache):
    """Real cache implementation, backed by a dedicated OpenSearch index
    using the SDD's already-named `ai-rdr-threat-intel-*` field names
    (`ioc_value`, `ioc_type`, `xforce_score`, `malware_family`,
    `threat_category`, `lookup_status`, `cache_expiry`) - task 4.3 is the
    first thing that actually populates this index. Deliberately NOT
    exercised against live OpenSearch in this phase, same disclosed-not-
    proven status as every other `Real*`/`OpenSearch*` class in this
    codebase; constructing this class opens no network connection, only
    `get()`/`put()` need a reachable indexer.

    **Deliberately a single, non-rotating index** (default `ai-rdr-threat-
    intel-cache`), NOT a daily-rotating `-YYYY.MM.DD` one the way
    `OpenSearchEventWriter`'s append-only log indices are - same category of
    disclosed judgment call `OpenSearchActionStore` (backend/arm.py) already
    made for its own `ai-rdr-arm-action-state` index. A cache needs `get()`
    to find a document written on a *previous* day within its 24h TTL by a
    stable id; a daily-rotating index would silently turn every cache
    lookup into a guaranteed miss once midnight UTC passes mid-TTL, directly
    defeating the whole point of this class. One document per (ioc_type,
    ioc_value) pair, `_id` = `"{ioc_type}:{ioc_value}"`, overwritten in
    place on every `put()` - matching `OpenSearchActionStore`'s own
    get/put-by-id semantics exactly.
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 9200,
        index: str = "ai-rdr-threat-intel-cache",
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
        # Real perf fix (backend-wide latency audit, 2026-10-15) - see
        # OpenSearchActionStore.__init__'s own comment for the full
        # reasoning; this cache is consulted on every threat-intel lookup,
        # which is exactly the hot path CachedThreatIntelClient exists to
        # protect from VirusTotal's own 4/min free-tier limit.
        import requests  # lazy import - see RealXForceClient's own convention

        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify_ssl

    def _url(self, path: str) -> str:
        return f"https://{self.host}:{self.port}/{path}"

    @staticmethod
    def _doc_id(ioc_type: str, ioc_value: str) -> str:
        return f"{ioc_type}:{ioc_value}"

    def get(self, ioc_type: str, ioc_value: str) -> Optional[ThreatIntelResult]:
        import requests  # lazy import - see RealXForceClient's own convention

        try:
            resp = self._session.get(
                self._url(f"{self.index}/_doc/{self._doc_id(ioc_type, ioc_value)}"),
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout:
            return None  # degraded mode - treat exactly like a miss
        except requests.exceptions.RequestException:
            # Any other transport-level failure (DNS, connection refused,
            # TLS, etc.) - same never-raise discipline as
            # RealVirusTotalClient.lookup().
            return None

        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            # Any other non-2xx response (403, 500, etc.) - a cache-backend
            # failure, not a crash. No raise_for_status() here (that's
            # exactly the bug being fixed): treat it as a miss.
            return None

        try:
            doc = resp.json()["_source"]
        except (ValueError, KeyError, TypeError):
            # 2xx but an unparseable/unexpected body shape - still a
            # failure, not a crash.
            return None

        import datetime  # lazy import - see OpenSearchEventWriter._index_name's own convention

        cache_expiry = doc.get("cache_expiry")
        if cache_expiry is not None:
            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
            if now >= cache_expiry:
                return None  # expired - treat exactly like a miss

        return ThreatIntelResult(
            matched=bool(doc.get("matched", False)),
            indicator=doc.get("indicator"),
            source=doc.get("source", "virustotal"),
            raw={
                "lookup_status": doc.get("lookup_status"),
                "xforce_score": doc.get("xforce_score"),
                "malware_family": doc.get("malware_family"),
                "threat_category": doc.get("threat_category"),
            },
        )

    def put(self, ioc_type: str, ioc_value: str, result: ThreatIntelResult, ttl_seconds: float) -> None:
        import requests  # lazy import - see RealXForceClient's own convention
        import datetime  # lazy import - see OpenSearchEventWriter._index_name's own convention

        raw = result.raw or {}
        now = datetime.datetime.now(datetime.timezone.utc)
        expiry = (now + datetime.timedelta(seconds=ttl_seconds)).isoformat()
        doc = {
            "ioc_type": ioc_type,
            "ioc_value": ioc_value,
            "matched": result.matched,
            "indicator": result.indicator,
            "source": result.source,
            "xforce_score": raw.get("xforce_score"),
            "malware_family": raw.get("malware_family"),
            "threat_category": raw.get("threat_category"),
            "lookup_status": raw.get("lookup_status"),
            "cache_expiry": expiry,
        }
        try:
            resp = self._session.put(
                self._url(f"{self.index}/_doc/{self._doc_id(ioc_type, ioc_value)}"),
                timeout=self.timeout,
                json=doc,
            )
        except requests.exceptions.Timeout:
            return  # silently no-op - losing a cache write is low-stakes
        except requests.exceptions.RequestException:
            return

        if resp.status_code >= 400:
            # Non-2xx (403, 500, etc.) - silently no-op, same reasoning as
            # above. No raise_for_status() here (that's exactly the bug
            # being fixed).
            return


class CachedThreatIntelClient(ThreatIntelClient):
    """Wraps any other `ThreatIntelClient` + a `ThreatIntelCache` - the
    actual rate-limit protection VirusTotal's 4/min, 500/day free tier
    needs, proven (not just asserted) by
    `backend/tests/test_risk_fusion.py`'s call-counting tests against a
    `FakeThreatIntelClient`.

    `lookup()` checks the cache first, keyed on whichever of `ip`/`hash` is
    present in `indicators` - same key priority the wrapped client itself
    uses (`ip` before `hash`; see `RealVirusTotalClient.lookup()`). On a
    cache hit, the wrapped client's `lookup()` is **not called at all**. On
    a miss, calls the wrapped client once and writes the result back with
    `ttl_seconds` (default **24 hours** - disclosed judgment call, balances
    staleness against the free tier's daily quota; revisit with real usage
    data later).

    If `indicators` carries neither `ip` nor `hash`, there is nothing to key
    the cache on - this falls straight through to the wrapped client
    (itself a no-op/no-HTTP-call short-circuit for every real client in this
    codebase), without touching the cache at all.

    **Disclosed scope note**: caches whatever `ThreatIntelResult` the
    wrapped client returns, including a `lookup_status` of `"timeout"`/
    `"rate_limited"`/`"failed"` - simplest correct behavior for Phase A ("the
    result" is cached, full stop, matching the spec's literal wording), not
    a judgment that caching failures is definitely the right long-term
    choice. A smarter failure-aware TTL (e.g. don't cache transient
    failures, or cache them for a much shorter time) is a plausible later
    refinement, not built here.
    """

    def __init__(
        self,
        wrapped: ThreatIntelClient,
        cache: ThreatIntelCache,
        ttl_seconds: float = 24 * 60 * 60.0,
    ) -> None:
        self.wrapped = wrapped
        self.cache = cache
        self.ttl_seconds = ttl_seconds

    @staticmethod
    def _key(indicators: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
        ip = indicators.get("ip")
        file_hash = indicators.get("hash")
        if ip:
            return "ip", ip
        if file_hash:
            return "hash", file_hash
        return None, None

    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        ioc_type, ioc_value = self._key(indicators)
        if ioc_type is None or ioc_value is None:
            return self.wrapped.lookup(indicators)

        # Belt-and-suspenders: `cache.get()` is contractually never
        # supposed to raise (see `ThreatIntelCache`'s own docstring), but a
        # cache-backend failure of any kind must degrade to "one entity's
        # enrichment falls through to the real client", never crash the
        # whole batch - don't just trust the contract, defend against a
        # violation of it too. Mirrors this codebase's layered-safety style
        # (RealVirusTotalClient catches several distinct exception
        # categories rather than relying on a single broad guard).
        try:
            cached = self.cache.get(ioc_type, ioc_value)
        except Exception:
            cached = None
        if cached is not None:
            return cached

        result = self.wrapped.lookup(indicators)
        try:
            self.cache.put(ioc_type, ioc_value, result, self.ttl_seconds)
        except Exception:
            pass  # losing a cache write is low-stakes - never let it mask a real result
        return result


# ---------------------------------------------------------------------------
# Network-layer signal seam (task 2.7; planning/task-breakdown.md's own
# §2.7 section - Phase A only, same disclosed-not-proven status as
# RealXForceClient above: no live Zeek, no live wiring into run_once() in
# this phase). Mirrors ThreatIntelClient/ThreatIntelResult's exact shape on
# purpose (one ABC, one real-but-stub implementation, one fake for tests)
# rather than inventing a parallel shape - `fuse()` already knows how to
# treat a `matched: bool` + `indicator: Optional[str]` result as a
# corroborating signal, so this reuses that same mental model instead of a
# bespoke one.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NetworkSignalResult:
    """One network-layer check's outcome, covering §2.7's three named
    heuristics at once (beaconing / exfiltration-volume / lateral-movement) -
    deliberately NOT three separate result types, since `fuse()` only ever
    needs to know "did anything network-side corroborate this entity",
    exactly the same granularity `ThreatIntelResult.matched` already gives
    it for threat-intel.

    matched    - True iff at least one of the three heuristics below fired.
                 False (not None) is the normal "checked, clean" result,
                 identical in spirit to `ThreatIntelResult.matched`.
    indicator  - the suspicious destination (IP/domain) that triggered a
                 match, for the dashboard note and audit trail. None when
                 matched is False.
    source     - free-text provenance ("zeek" for a real check, "fake" for
                 test fixtures) - never used for control flow.
    raw        - the per-heuristic breakdown, always populated when matched
                 (`{"beaconing_detected": bool, "exfil_volume_anomaly":
                 bool, "lateral_movement_detected": bool}`) so a caller can
                 see *which* heuristic(s) fired, even though `fuse()` itself
                 only reads `matched`/`indicator` - same "detail lives in
                 raw, control flow doesn't" convention as
                 `ThreatIntelResult.raw`.
    """

    matched: bool
    indicator: Optional[str] = None
    source: str = "unknown"
    raw: Optional[Dict[str, Any]] = None


class NetworkSignalSource(ABC):
    """Abstract network-layer check, mirroring `ThreatIntelClient` exactly:
    one ABC, one real stub (`ZeekNetworkSignalSource`, parameterized but
    never exercised live here), one fake for tests
    (`backend.tests.fakes.FakeNetworkSignalSource`)."""

    @abstractmethod
    def check(self, host_id: str) -> NetworkSignalResult:
        """Check `host_id` for the three §2.7 heuristics. Must return a
        `NetworkSignalResult`, never raise for an ordinary "nothing
        suspicious" result (only for a genuine transport/backend failure -
        same never-raise discipline every other real client in this
        codebase already follows)."""


#: Real `host_id` -> IP mapping. This project's second, disclosed, explicit
#: hardcoded-host-list pattern (the first being `ansible-devops-staff`'s own
#: inventory) - airdr-target is the project's only monitored target today
#: (user-confirmed, task-breakdown.md S2.7's "flat-LAN question resolved"
#: note, 2026-10-20); extend this dict, not the class's own logic, once a
#: second target host exists.
DEFAULT_HOST_IP_MAP: Dict[str, str] = {"airdr-target": "10.20.0.64"}

#: airdr-target's only legitimate network peers today - its own monitoring
#: infrastructure. Anything else it talks to is suspicious by definition in
#: this environment (no generic internal/external LAN heuristic needed with
#: a single target - same S2.7 note as above).
DEFAULT_KNOWN_GOOD_PEER_IPS: frozenset = frozenset({
    "10.20.0.62",  # airdr-siem - Wazuh agent reporting
    "10.20.0.63",  # airdr-detect - arm-executor SSH control channel
})

#: Need at least this many connections to the SAME external destination
#: before jitter is even a meaningful statistic (3 intervals from 4 points) -
#: fewer than this is "not enough data," not "clean."
_BEACONING_MIN_CONNECTIONS = 4

_EXFIL_RECENT_WINDOW_SECONDS = 300.0  # last 5 minutes
_EXFIL_BASELINE_WINDOW_SECONDS = 3600.0  # the 1 hour preceding the recent window


def _iter_conn_log_lines(zeek_log_dir: str):
    """Yields parsed JSON dicts from conn.log, skipping any line that isn't
    valid JSON (a partially-written line at the exact moment Zeek is
    rotating/writing is a real, expected occurrence, not a fatal error) and
    the whole file when it doesn't exist yet (fresh install, Zeek not
    started, or Phase B's own install never having run) - never raises,
    same never-raise discipline every other real client in this codebase
    follows."""
    path = f"{zeek_log_dir}/conn.log"
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
    except OSError:
        return


# ---------------------------------------------------------------------------
# Shared heuristic logic (task 2.7 Phase C) - module-level, not bound to
# either ZeekNetworkSignalSource (local file) or OpenSearchNetworkSignalSource
# (real live default - see that class's own docstring for why the local-file
# version can't be the live default: IRDP runs on airdr-detect, Zeek runs on
# airdr-target, different hosts, no local file access). Both classes fetch
# `conns` (a list of dicts shaped like one raw conn.log JSON line -
# `id.orig_h`/`id.resp_h`/`ts`/`orig_bytes`/`orig_ip_bytes`) from their own
# different source and hand it to the SAME two functions below - the
# detection logic itself must not care where the rows came from.
# ---------------------------------------------------------------------------


def _detect_beaconing(
    conns: List[Dict[str, Any]],
    host_ip: str,
    known_good_peer_ips: "frozenset[str]",
    jitter_threshold: float,
) -> Optional[str]:
    by_dest: Dict[str, List[float]] = {}
    for c in conns:
        if c.get("id.orig_h") != host_ip:
            continue
        dest = c.get("id.resp_h")
        ts = c.get("ts")
        if dest is None or ts is None or dest in known_good_peer_ips or dest == host_ip:
            continue
        by_dest.setdefault(dest, []).append(float(ts))

    for dest, timestamps in by_dest.items():
        if len(timestamps) < _BEACONING_MIN_CONNECTIONS:
            continue
        timestamps.sort()
        deltas = [b - a for a, b in zip(timestamps, timestamps[1:])]
        mean_delta = statistics.fmean(deltas)
        if mean_delta <= 0:
            continue
        jitter = statistics.pstdev(deltas) / mean_delta
        if jitter <= jitter_threshold:
            return dest
    return None


def _detect_exfil_volume(
    conns: List[Dict[str, Any]],
    host_ip: str,
    now: float,
    baseline_multiplier: float,
) -> bool:
    recent_bytes = 0.0
    baseline_bytes = 0.0
    for c in conns:
        if c.get("id.orig_h") != host_ip:
            continue
        ts = c.get("ts")
        if ts is None:
            continue
        ts = float(ts)
        # orig_bytes (app-layer payload) is preferred when Zeek could
        # actually reconstruct it; orig_ip_bytes (raw on-wire bytes,
        # always populated) is the fallback - matches conn.log's own
        # documented field semantics, never guessed.
        sent = c.get("orig_bytes")
        if sent is None:
            sent = c.get("orig_ip_bytes", 0)
        age = now - ts
        if 0 <= age <= _EXFIL_RECENT_WINDOW_SECONDS:
            recent_bytes += float(sent)
        elif _EXFIL_RECENT_WINDOW_SECONDS < age <= (
            _EXFIL_RECENT_WINDOW_SECONDS + _EXFIL_BASELINE_WINDOW_SECONDS
        ):
            baseline_bytes += float(sent)

    if baseline_bytes <= 0:
        # No real baseline yet (fresh install, or a genuinely quiet host) -
        # "anomalous against a baseline that doesn't exist" is not a
        # meaningful claim, so this deliberately does NOT flag, even if
        # recent_bytes is nonzero. Matches ThreatIntelResult's own "no data
        # is not a match" convention.
        return False

    baseline_rate = baseline_bytes / _EXFIL_BASELINE_WINDOW_SECONDS
    recent_rate = recent_bytes / _EXFIL_RECENT_WINDOW_SECONDS
    return recent_rate > baseline_rate * baseline_multiplier


def _network_signal_result_from_conns(
    conns: List[Dict[str, Any]],
    host_ip: str,
    *,
    now: float,
    known_good_peer_ips: "frozenset[str]",
    beaconing_jitter_threshold: float,
    exfil_volume_baseline_multiplier: float,
    source: str,
) -> NetworkSignalResult:
    """Runs both implemented heuristics and assembles the one
    `NetworkSignalResult` both real `NetworkSignalSource` implementations
    return - the shared "glue" so neither class duplicates this assembly
    logic, only how `conns` gets fetched."""
    beaconing_dest = _detect_beaconing(conns, host_ip, known_good_peer_ips, beaconing_jitter_threshold)
    exfil_anomaly = _detect_exfil_volume(conns, host_ip, now, exfil_volume_baseline_multiplier)
    matched = beaconing_dest is not None or exfil_anomaly

    return NetworkSignalResult(
        matched=matched,
        indicator=beaconing_dest if beaconing_dest is not None else None,
        source=source,
        raw=(
            {
                "beaconing_detected": beaconing_dest is not None,
                "exfil_volume_anomaly": exfil_anomaly,
                "lateral_movement_detected": False,  # deliberately not implemented, see class docstrings
            }
            if matched
            else None
        ),
    )


class ZeekNetworkSignalSource(NetworkSignalSource):
    """Real implementation, reading Zeek's JSON-formatted `conn.log` directly
    off the local filesystem. **Not this project's live default** (task 2.7
    Phase C, 2026-10-20) - IRDP's `run_once()` runs on `airdr-detect`, while
    Zeek itself runs on `airdr-target`, a different host; a local file read
    here can never see the real log. `OpenSearchNetworkSignalSource` below
    is the real live default, reading the SAME shape of data shipped into a
    new `ai-rdr-network-events-*` index instead. This class is kept (not
    deleted) because it's still correct for a same-host deployment (a future
    environment where IRDP and Zeek co-locate) and its tests exercise the
    shared heuristic functions without needing an OpenSearch mock.

    Evaluates two of §2.7's three heuristics for real:

      - **C2 beaconing**: >= `_BEACONING_MIN_CONNECTIONS` connections from
        this host to the SAME external (not in `known_good_peer_ips`)
        destination, with low jitter (coefficient of variation of the
        inter-connection time deltas) <= `beaconing_jitter_threshold`.
      - **Exfiltration volume**: outbound bytes/second from this host over
        the last `_EXFIL_RECENT_WINDOW_SECONDS` exceeding the preceding
        `_EXFIL_BASELINE_WINDOW_SECONDS` baseline rate by more than
        `exfil_volume_baseline_multiplier`x.

    **Lateral movement is deliberately NOT implemented** - it inherently
    requires movement BETWEEN target hosts, which cannot happen or be
    tested with only one real target (task-breakdown.md S2.7's own
    "lateral-movement heuristic deferred" note, 2026-10-20). Add it once a
    second target host exists - guessing at it now with no second host to
    ever validate against would be exactly the "guess once and leave it"
    S2.7's own text explicitly warned against.

    Never raises for an ordinary "nothing suspicious" or "no data yet"
    result - `_iter_conn_log_lines()` already degrades a missing/unreadable
    log file to an empty iterator, and both heuristics below treat "not
    enough data" as "clean, not a match," not an error.
    """

    def __init__(
        self,
        zeek_log_dir: str = "/opt/zeek/logs/current",
        beaconing_jitter_threshold: float = 0.1,
        exfil_volume_baseline_multiplier: float = 5.0,
        lateral_movement_host_count_threshold: int = 3,
        host_ip_map: Optional[Dict[str, str]] = None,
        known_good_peer_ips: Optional["frozenset[str]"] = None,
        now: Optional[float] = None,
    ) -> None:
        self.zeek_log_dir = zeek_log_dir
        self.beaconing_jitter_threshold = beaconing_jitter_threshold
        self.exfil_volume_baseline_multiplier = exfil_volume_baseline_multiplier
        # Not read by check() yet - kept as a real, disclosed constructor
        # parameter (not silently dropped) so a caller who later adds
        # lateral-movement logic doesn't need to touch this class's own
        # __init__ signature or any already-wired caller.
        self.lateral_movement_host_count_threshold = lateral_movement_host_count_threshold
        self.host_ip_map = dict(host_ip_map) if host_ip_map is not None else dict(DEFAULT_HOST_IP_MAP)
        self.known_good_peer_ips = (
            frozenset(known_good_peer_ips) if known_good_peer_ips is not None else DEFAULT_KNOWN_GOOD_PEER_IPS
        )
        self._now = now  # test seam only; None means "use real time.time()"

    def _current_time(self) -> float:
        return self._now if self._now is not None else time.time()

    def check(self, host_id: str) -> NetworkSignalResult:
        host_ip = self.host_ip_map.get(host_id)
        if host_ip is None:
            # No real IP mapping for this host_id - nothing to check against,
            # not an error (matches every other real client's "no data yet"
            # convention in this codebase).
            return NetworkSignalResult(
                matched=False, source="zeek", raw={"error": f"no host_ip_map entry for {host_id!r}"}
            )

        conns = list(_iter_conn_log_lines(self.zeek_log_dir))
        return _network_signal_result_from_conns(
            conns,
            host_ip,
            now=self._current_time(),
            known_good_peer_ips=self.known_good_peer_ips,
            beaconing_jitter_threshold=self.beaconing_jitter_threshold,
            exfil_volume_baseline_multiplier=self.exfil_volume_baseline_multiplier,
            source="zeek",
        )


class NullNetworkSignalSource(NetworkSignalSource):
    """Real, no-op `NetworkSignalSource` implementation - mirrors
    `NullThreatIntelClient` exactly. Always returns an unmatched result
    regardless of `host_id`, so every real fused result produced through
    this source is identical to today's (pre-task-2.7) behavior - this is
    the live default for as long as Phase B (real Zeek) doesn't exist.
    Swapping in `ZeekNetworkSignalSource` later needs zero `fuse()`/pipeline
    changes, same constructor-is-always-safe, same `check()` contract."""

    def check(self, host_id: str) -> NetworkSignalResult:
        return NetworkSignalResult(matched=False, source="none configured")


class OpenSearchNetworkSignalSource(NetworkSignalSource):
    """Real, LIVE-DEFAULT implementation (task 2.7 Phase C, 2026-10-20) -
    queries a dedicated `ai-rdr-network-events-*` OpenSearch index instead
    of reading `conn.log` off a local filesystem. Exists because IRDP's
    `run_once()` runs on `airdr-detect` while Zeek runs on `airdr-target` -
    `ZeekNetworkSignalSource`'s local-file read can never see the real log
    across that host boundary. A small shipper on `airdr-target`
    (`ansible-devops-staff`'s `setup_airdr_zeek_network_monitoring.yml`)
    tails the real `conn.log` and bulk-writes rows into this index, tagged
    with `host_id` and the connection fields renamed to underscore form
    (`id_orig_h`/`id_resp_h`, not `id.orig_h`/`id.resp_h`) - dotted top-level
    JSON keys are ambiguous in OpenSearch's default dynamic mapping (could
    be read back as a literal dotted field name or as implicit nesting
    depending on settings), so the shipper avoids the ambiguity entirely
    rather than relying on either interpretation. `_query_conns()` below
    translates each hit's underscore fields back into the SAME dotted
    in-memory shape `_detect_beaconing()`/`_detect_exfil_volume()` already
    expect (matching `ZeekNetworkSignalSource`'s own shape exactly) - the
    shared heuristic functions themselves never needed to change for this.

    This is this project's **second** OpenSearch-backed real class to query
    (not just write) its own index - `OpenSearchThreatIntelCache.get()` is
    the first and only sibling; this class's `_query_conns()` mirrors its
    exact never-raise discipline (lazy `import requests`, a `Session` with
    basic auth, `Timeout`/`RequestException` both degrade to "no rows," no
    `raise_for_status()`, any non-2xx or unparseable body also degrades to
    "no rows" rather than raising) - a transient OpenSearch outage must
    degrade this signal to "clean," never crash the whole poll cycle, same
    standing discipline every real client in this codebase already follows.
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 9200,
        index: str = "ai-rdr-network-events-*",
        verify_ssl: bool = False,
        timeout: float = 10.0,
        beaconing_jitter_threshold: float = 0.1,
        exfil_volume_baseline_multiplier: float = 5.0,
        lateral_movement_host_count_threshold: int = 3,
        host_ip_map: Optional[Dict[str, str]] = None,
        known_good_peer_ips: Optional["frozenset[str]"] = None,
        now: Optional[float] = None,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.index = index
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.beaconing_jitter_threshold = beaconing_jitter_threshold
        self.exfil_volume_baseline_multiplier = exfil_volume_baseline_multiplier
        self.lateral_movement_host_count_threshold = lateral_movement_host_count_threshold
        self.host_ip_map = dict(host_ip_map) if host_ip_map is not None else dict(DEFAULT_HOST_IP_MAP)
        self.known_good_peer_ips = (
            frozenset(known_good_peer_ips) if known_good_peer_ips is not None else DEFAULT_KNOWN_GOOD_PEER_IPS
        )
        self._now = now  # test seam only; None means "use real time.time()"

        import requests  # lazy import - see OpenSearchThreatIntelCache's own convention

        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify_ssl

    def _current_time(self) -> float:
        return self._now if self._now is not None else time.time()

    def _url(self, path: str) -> str:
        return f"https://{self.host}:{self.port}/{path}"

    def _query_conns(self, host_id: str, start: float, end: float) -> List[Dict[str, Any]]:
        import requests  # lazy import - see OpenSearchThreatIntelCache's own convention

        query = {
            "size": 10000,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"host_id": host_id}},
                        {"range": {"ts": {"gte": start, "lte": end}}},
                    ]
                }
            },
        }
        try:
            resp = self._session.post(self._url(f"{self.index}/_search"), json=query, timeout=self.timeout)
        except requests.exceptions.Timeout:
            return []  # degraded mode - treat exactly like "no rows"
        except requests.exceptions.RequestException:
            return []

        if resp.status_code >= 400:
            # Non-2xx (403, 500, including "no matching index yet" on a
            # brand-new deployment) - a backend failure, not a crash. No
            # raise_for_status() here, same fix OpenSearchActionStore's own
            # incident already applied project-wide.
            return []

        try:
            hits = resp.json()["hits"]["hits"]
        except (ValueError, KeyError, TypeError):
            return []

        conns = []
        for hit in hits:
            doc = hit.get("_source", {})
            # Translate the shipper's underscore field names back into the
            # dotted shape the shared heuristic functions expect - see this
            # class's own docstring for why the shipper uses underscores on
            # the wire in the first place.
            conns.append(
                {
                    "ts": doc.get("ts"),
                    "id.orig_h": doc.get("id_orig_h"),
                    "id.resp_h": doc.get("id_resp_h"),
                    "orig_bytes": doc.get("orig_bytes"),
                    "orig_ip_bytes": doc.get("orig_ip_bytes"),
                }
            )
        return conns

    def check(self, host_id: str) -> NetworkSignalResult:
        host_ip = self.host_ip_map.get(host_id)
        if host_ip is None:
            return NetworkSignalResult(
                matched=False, source="zeek-opensearch", raw={"error": f"no host_ip_map entry for {host_id!r}"}
            )

        now = self._current_time()
        window_start = now - (_EXFIL_RECENT_WINDOW_SECONDS + _EXFIL_BASELINE_WINDOW_SECONDS)
        conns = self._query_conns(host_id, window_start, now)

        return _network_signal_result_from_conns(
            conns,
            host_ip,
            now=now,
            known_good_peer_ips=self.known_good_peer_ips,
            beaconing_jitter_threshold=self.beaconing_jitter_threshold,
            exfil_volume_baseline_multiplier=self.exfil_volume_baseline_multiplier,
            source="zeek-opensearch",
        )


# ---------------------------------------------------------------------------
# The fusion rule itself
# ---------------------------------------------------------------------------


def fuse(
    ml_detection: Dict[str, Any],
    threat_intel_result: Optional[ThreatIntelResult],
    honey_file_triggered: bool = False,
    network_signal_result: Optional[NetworkSignalResult] = None,
) -> Dict[str, Any]:
    """The core corroboration-table fusion rule (planning/risk-fusion-spec.md
    - designed here, not extracted from the SDD, which gives no formula for
    this; disclosed there explicitly).

    `ml_detection` is one `ai-rdr-ml-detections-*`-shaped dict, matching
    `backend/ml_scoring.py`'s `score_windows()` output field names exactly
    (`host_id`, `process_id`, `anomaly_score`). `anomaly_score` may be absent
    or None to represent "no ML signal available for this entity" (the
    corroboration table's 3rd row) - `host_id` is still required even then,
    since Risk Fusion always operates on a known entity.

    `threat_intel_result` may be None (equivalent to an unmatched/no-op
    lookup - the same as `ThreatIntelResult(matched=False)`) for callers that
    have not run a threat-intel lookup at all yet.

    `honey_file_triggered` is accepted ONLY to populate the dashboard's
    display-only Honey-File signal slot (planning/risk-fusion-spec.md's
    output-shape section) - it never participates in the risk_tier decision
    below. Honey-file's real routing is ARM's own `select_playbook()`
    special-case, upstream of this function entirely.

    Corroboration table (spec's exact 4 rows, `threshold` = DEFAULT_THRESHOLD
    = 0.65, `model.DEFAULT_THRESHOLD`):

        anomaly_score < threshold (or absent) , no match  -> low
        anomaly_score >= threshold            , no match  -> medium
        any / no ML signal                    , match     -> high
        anomaly_score >= threshold            , match     -> critical

    `network_signal_result` (task 2.7, optional, default None) extends this
    table with one more real corroboration rule, designed here and disclosed
    as a judgment call exactly like the 4-row table above - §2.7's own text
    only states the *principle* ("a bare beaconing heuristic alone should
    not auto-escalate"; "corroborated with threat-intel... could reasonably
    escalate tier"), not an exact rule:

        - Network signal is NEVER evaluated in isolation. If it is the ONLY
          active signal (ml_detection below threshold/absent AND no
          threat-intel match), the base tier stays exactly what the 4-row
          table already gives it (`low`) - this is what "a bare beaconing
          heuristic alone should not auto-escalate" means operationally,
          not just a slogan.
        - If the network signal matches AND at least one of ML/threat-intel
          also already pushed the base tier to `medium` or `high`, that is
          two independent signals agreeing - escalate exactly one step up
          the same lattice (`medium` -> `high`, `high` -> `critical`),
          capped at `critical` (a `critical` base tier - ML+threat-intel
          already agreeing - has nowhere higher to escalate to).
        - This keeps the existing "no single weak signal alone reaches the
          top tier" invariant intact for a THIRD signal too, rather than
          grafting network on as a special case that could bypass it.

    When `network_signal_result` is None (the default - no caller has run a
    network check yet, or task 2.7 Phase B isn't wired in), the tier
    decision and every output field are **byte-for-byte identical** to this
    function's pre-task-2.7 behavior - this is a strict backward-compatible
    extension, not a redesign; every existing caller/test keeps working
    unchanged.

    Returns one dict carrying BOTH output shapes the spec describes, under
    unambiguous, distinctly-named keys so a caller can't confuse them:

      ARM's trigger-payload fields (flat, matches `POST /api/arm/trigger` /
      `select_playbook()`'s own contract exactly):
        risk_tier, host, entity, arm_signals (flat list, e.g.
        ["ml_anomaly"], ["threat_intel"], or both - a caller building the
        real ARM payload maps this list onto the `signals` key
        `select_playbook()` reads), process_id, indicator.

      The dashboard/explainability fields (analysis/demo-analysis.md's
      contract - a DIFFERENT shape under a DIFFERENT key than arm_signals,
      named distinctly on purpose):
        dashboard_signals: [{label, v (0-1), note}] x3 (Honey-File/ML/
        Threat-Intel, in that order), fusion_line (templated string, no LLM
        call, per task-breakdown.md's "Verdict-sentence generator" note).
    """
    threshold = DEFAULT_THRESHOLD

    host_id = ml_detection.get("host_id") if ml_detection else None
    process_id = ml_detection.get("process_id") if ml_detection else None
    ml_score = ml_detection.get("anomaly_score") if ml_detection else None
    ml_above_threshold = ml_score is not None and ml_score >= threshold

    matched = bool(threat_intel_result and threat_intel_result.matched)
    indicator = threat_intel_result.indicator if (threat_intel_result and matched) else None

    # The tier lattice - order matters (critical checked first): a
    # corroboration requirement, not a blend, per the spec's "Why this
    # shape, not a weighted-sum score" section - no single weak signal can
    # reach the top tier alone, by construction.
    if ml_above_threshold and matched:
        risk_tier = "critical"
    elif matched:
        risk_tier = "high"
    elif ml_above_threshold:
        risk_tier = "medium"
    else:
        risk_tier = "low"

    # Task 2.7's one-step escalation rule - see fuse()'s own docstring for
    # the full reasoning. network_matched is computed either way (used for
    # arm_signals/dashboard_signals below regardless of whether it ends up
    # escalating anything), but the escalation itself only ever applies on
    # top of an ALREADY-corroborated (medium/high) base tier - never on
    # `low`, which is exactly the "never evaluated in isolation" guarantee.
    network_matched = bool(network_signal_result and network_signal_result.matched)
    network_indicator = (
        network_signal_result.indicator if (network_signal_result and network_matched) else None
    )
    if network_matched and risk_tier == "medium":
        risk_tier = "high"
    elif network_matched and risk_tier == "high":
        risk_tier = "critical"
    # risk_tier == "low" or "critical": no change (floor and ceiling of the
    # lattice respectively) - see docstring.

    arm_signals: List[str] = []
    if ml_above_threshold:
        arm_signals.append("ml_anomaly")
    if matched:
        arm_signals.append("threat_intel")
    if network_matched:
        arm_signals.append("network_signal")

    entity = f"{host_id}:{process_id}" if (host_id and process_id is not None) else host_id

    # The flat ARM-payload `indicator` field stays threat-intel-only,
    # deliberately NOT overloaded with the network indicator too - a single
    # field conflating two different IOC kinds (threat-intel hash/IP vs. a
    # network C2 destination) would be a real ambiguity for ARM's own
    # payload consumers. The network indicator is surfaced separately,
    # only in dashboard_signals/raw below, never in this flat field.

    # --- dashboard signals (display-only Honey-File slot included here) ---
    dashboard_signals = [
        {
            "label": "Honey-File",
            "v": 1.0 if honey_file_triggered else 0.0,
            "note": (
                "Honey-file access detected (routed separately by ARM's own "
                "PB-04 bypass; shown here for display only)"
                if honey_file_triggered
                else "No honey-file activity observed"
            ),
        },
        {
            "label": "ML Anomaly",
            "v": float(ml_score) if ml_score is not None else 0.0,
            "note": (
                f"anomaly_score={ml_score:.2f} (threshold={threshold:.2f})"
                if ml_score is not None
                else "no ML anomaly signal available"
            ),
        },
        {
            "label": "Threat-Intel",
            "v": 1.0 if matched else 0.0,
            "note": (f"known-bad match on {indicator}" if matched else "no threat-intel match"),
        },
    ]
    # Task 2.7 - a 4th "Network" slot is appended ONLY when a caller
    # actually passed a network_signal_result (not None) - when it's the
    # default None (no caller wired this in yet), dashboard_signals stays
    # EXACTLY 3 entries, byte-for-byte the same as before task 2.7, per
    # fuse()'s own backward-compatibility guarantee documented above.
    if network_signal_result is not None:
        dashboard_signals.append(
            {
                "label": "Network",
                "v": 1.0 if network_matched else 0.0,
                "note": (
                    f"network-layer match on {network_indicator}"
                    if network_matched
                    else "no network-layer anomaly observed"
                ),
            }
        )

    # --- fusion_line: templated, no LLM call ---
    ml_phrase = (
        f"ML anomaly score of {ml_score:.2f}" if ml_score is not None else "no ML anomaly signal available"
    )
    ti_phrase = (
        f"corroborated by a known-bad X-Force match on {indicator}" if matched else "no threat-intel match"
    )
    fusion_line = f"{ml_phrase}; {ti_phrase} -> risk_tier: {risk_tier}."
    # Same backward-compatibility rule as dashboard_signals above - the
    # network clause is only appended to fusion_line when a caller actually
    # passed a network_signal_result; the default-None case produces the
    # exact same string as before task 2.7.
    if network_signal_result is not None:
        network_phrase = (
            f"network-layer match on {network_indicator}"
            if network_matched
            else "no network-layer anomaly observed"
        )
        fusion_line = f"{ml_phrase}; {ti_phrase}; {network_phrase} -> risk_tier: {risk_tier}."

    return {
        # ARM trigger-payload fields
        "risk_tier": risk_tier,
        "host": host_id,
        "entity": entity,
        "process_id": process_id,
        "indicator": indicator,
        "arm_signals": arm_signals,
        # dashboard/explainability fields
        "dashboard_signals": dashboard_signals,
        "fusion_line": fusion_line,
    }


# ---------------------------------------------------------------------------
# Trigger-sender seam (mirrors EventWriter exactly)
# ---------------------------------------------------------------------------


class TriggerSender(ABC):
    """Abstraction for actually notifying ARM of a fused result - same seam
    pattern as `backend.irdp.writer.EventWriter`. `send()` takes `fuse()`'s
    output dict directly (not a pre-built ARM payload) so implementations
    own the mapping from `arm_signals` onto the `signals` key
    `select_playbook()` reads, in one place."""

    @abstractmethod
    def send(self, fused: Dict[str, Any]) -> Dict[str, Any]:
        """Notify ARM of `fused` (a `fuse()` result dict) and return
        whatever response comes back (a real implementation returns ARM's
        JSON response body; a fake returns a synthetic acknowledgement)."""


def _arm_payload(fused: Dict[str, Any]) -> Dict[str, Any]:
    """Builds the exact flat payload `POST /api/arm/trigger` /
    `select_playbook()` expects out of a `fuse()` result - the one place
    that maps `arm_signals` onto the `signals` key ARM's code actually reads,
    so `TriggerSender` implementations don't each have to know that mapping
    themselves."""
    payload = {
        "host": fused["host"],
        "entity": fused["entity"],
        "risk_tier": fused["risk_tier"],
        "signals": list(fused.get("arm_signals") or []),
    }
    if fused.get("process_id") is not None:
        payload["process_id"] = fused["process_id"]
    if fused.get("indicator"):
        payload["indicator"] = fused["indicator"]
    if fused.get("ml_detection") is not None:
        # Task "human-feedback training loop" (2026-10-15) - see
        # pipeline.py's own wiring-site comment for why this travels with
        # the trigger payload at all: it's what lets a later human
        # approve/deny decision be joined back to the exact feature
        # vector the model scored, with no fragile after-the-fact lookup.
        payload["ml_detection"] = fused["ml_detection"]
    return payload


class HttpTriggerSender(TriggerSender):
    """Real implementation - POSTs `_arm_payload(fused)` to ARM's already-live
    `POST /api/arm/trigger` (backend/app.py). Deliberately NOT exercised
    against a live endpoint in this phase (no reachable ARM deployment is
    assumed here - task instructions); constructing this class opens no
    connection, only `send()` needs a reachable ARM endpoint, matching every
    other real-HTTP class's convention in this codebase (lazy `requests`
    import)."""

    def __init__(self, base_url: str, timeout: float = 10.0, verify_ssl: bool = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        # Real perf fix (backend-wide latency audit, 2026-10-15): one
        # `Session` per sender instance - smaller win here than the
        # OpenSearch stores (IRDP's poll is `Type=oneshot`, so this object
        # itself only lives for one poll invocation), but a single busy
        # poll catching up on backlog can still send several triggers to
        # the SAME ARM host in one run (confirmed real: multiple
        # triggers_sent per run_once() during the 2026-10-15 rehearsal) -
        # those now share one connection instead of each paying their own
        # TLS handshake.
        import requests  # lazy import - see event_source.RealWazuhEventSource

        self._session = requests.Session()
        self._session.verify = verify_ssl

    def send(self, fused: Dict[str, Any]) -> Dict[str, Any]:
        payload = _arm_payload(fused)
        # Tagged "irdp_poll" - this class's only real caller in this
        # project is IRDP's poll service (task ml-event-driven-ingest's
        # InProcessTriggerSender is the event-driven push path's own
        # sender instead). Lets ARM's TriggerDedupeStore tell "the slower
        # catch-up path is asking" apart from "the fast push path is
        # asking" - see that store's own docstring. A different real
        # caller of this class would get this same tag unless it
        # constructs its own sender; harmless either way since ARM only
        # ever treats the ABSENCE of "event_driven_push" specially, not
        # the presence of any particular other value.
        payload["source"] = "irdp_poll"
        resp = self._session.post(
            f"{self.base_url}/api/arm/trigger",
            json=payload,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()


class InProcessTriggerSender(TriggerSender):
    """Real implementation for the event-driven ML ingest path (task
    ml-event-driven-ingest; planning/ml-event-driven-architecture-spec.md
    Option A) - calls an already-constructed `ARM` instance's
    `handle_trigger()` directly, in the same process, instead of
    `HttpTriggerSender`'s real (if same-host) HTTP round trip. This is the
    concrete reason Option A's spec names as faster than IRDP's own
    poll-and-`HttpTriggerSender` path for the honey-file-equivalent handoff
    cost.

    Takes `arm` duck-typed (any object with a `handle_trigger(dict) -> dict`
    method), never imports or isinstance-checks `backend.arm.ARM` - same
    convention `backend/irdp/pipeline.py` already uses for `m2_client` (see
    that module's own comment on its `TYPE_CHECKING`-only import): this
    avoids a real import-order hazard (`backend.app` constructs both the
    `ARM` instance and this sender; `backend.arm` has no reason to import
    `backend.risk_fusion` at all, so there is no live cycle today, but
    duck-typing here means there never can be one, matching this codebase's
    existing discipline for exactly this situation).

    Builds `_arm_payload(fused)` exactly as `HttpTriggerSender.send()` does
    - the one place that maps `arm_signals` onto `signals` - so the record
    `arm.handle_trigger()` sees is byte-for-byte identical to what it would
    have received over HTTP."""

    def __init__(self, arm: Any) -> None:
        self.arm = arm

    def send(self, fused: Dict[str, Any]) -> Dict[str, Any]:
        payload = _arm_payload(fused)
        # Load-bearing for ARM's TriggerDedupeStore (task ml-event-driven-
        # ingest's disclosed gap, 2026-10-15) - this exact string is what
        # lets ARM.handle_trigger() recognize "this trigger came from the
        # fast, event-driven push path" and both (a) record it so a later,
        # slower IRDP poll re-discovering the same incident gets correctly
        # deduped against it, and (b) never dedupe THIS sender's own
        # repeated debounce-tick triggers against each other that way (see
        # TriggerDedupeStore's own docstring for the asymmetry) - rename
        # this string only in both places at once.
        payload["source"] = "event_driven_push"
        return self.arm.handle_trigger(payload)


def send_trigger_if_needed(fused: Dict[str, Any], sender: TriggerSender) -> Optional[Dict[str, Any]]:
    """Calls `sender.send()` only for `risk_tier` in `ARM_NOTIFIABLE_TIERS`
    ({"medium", "high", "critical"}) - matches `select_playbook()`'s own
    "Low tier has no playbook" design (arm.py: `select_playbook()` returns
    `None` for `risk_tier == "low"`, and `handle_trigger()` treats that as
    `logged_only`, never calling any playbook). Returns `None` (and never
    calls `sender`) for `low`, so a low-tier fused result never reaches ARM
    at all - not even to be told to ignore it."""
    if fused["risk_tier"] not in ARM_NOTIFIABLE_TIERS:
        return None
    return sender.send(fused)
