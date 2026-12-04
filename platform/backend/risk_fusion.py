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
import logging
import re
import statistics
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pipeline.training.model import DEFAULT_THRESHOLD

log = logging.getLogger(__name__)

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


class RealMalwareBazaarClient(ThreatIntelClient):
    """Real implementation of abuse.ch's MalwareBazaar hash-lookup API (task
    4.3's "local IOC fallback" - task-breakdown.md §4.3's exact wording:
    "MalwareBazaar (hash lookup) + ThreatFox (IP/domain lookup) via free
    Auth-Key"). Used as a FALLBACK behind `RealVirusTotalClient` via
    `FallbackThreatIntelClient` below, not as a replacement for it - this is
    what actually gives `AVAIL-1.2`'s degraded-mode requirement a real
    mechanism when VirusTotal itself is down/rate-limited, instead of just
    "retry" (task-breakdown.md's own framing).

    Hits `https://mb-api.abuse.ch/api/v1/` (confirmed directly against
    abuse.ch's own current API docs before writing this, not carried over
    from stale training data - abuse.ch now requires the `Auth-Key` header
    on every request, including MalwareBazaar's, a relatively recent change
    this project's own earlier IBM X-Force-era planning notes predate).
    Hash-only (no IP/domain capability) - `lookup()` short-circuits with no
    HTTP call at all when `indicators` carries no `hash`, exactly like
    `RealVirusTotalClient.lookup()`'s own short-circuit when neither `ip`
    nor `hash` is present.

    **Never raises for an ordinary failure** (same contract every other
    real `ThreatIntelClient` in this codebase follows): a timeout,
    connection error, non-2xx response (429 most importantly - no numeric
    rate limit is published, only "free under fair use"), or an unparseable
    body all degrade to `ThreatIntelResult(matched=False, raw={"lookup_
    status": ...})`, never a crash. A `lookup_status` of `"no_indicator"` is
    this client's own distinct case (no hash was even present to check) -
    `FallbackThreatIntelClient` below treats that differently from a real
    `"failed"/"timeout"/"rate_limited"` degraded result, since it means
    "this source can't help with this kind of indicator at all," not "this
    source tried and failed."

    **Matched decision**: MalwareBazaar's own `query_status` field -
    `"ok"` (with a non-empty `data` list) means the hash is a confirmed
    malware sample; `"hash_not_found"`/`"illegal_hash"` mean a real check
    was performed and came back clean/invalid, not a failure - distinct
    from a `"failed"`/`"timeout"` transport-level degraded result.
    """

    BASE_URL = "https://mb-api.abuse.ch/api/v1/"

    def __init__(self, auth_key: str = "", timeout: float = 3.0) -> None:
        self.auth_key = auth_key
        self.timeout = timeout
        import requests  # lazy import - see RealXForceClient's own convention

        self._session = requests.Session()
        self._session.headers["Auth-Key"] = auth_key

    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        file_hash = indicators.get("hash")
        if not file_hash:
            return ThreatIntelResult(matched=False, source="malwarebazaar", raw={"lookup_status": "no_indicator"})

        import requests  # lazy import - see RealXForceClient's own convention

        try:
            resp = self._session.post(
                self.BASE_URL,
                data={"query": "get_info", "hash": file_hash},
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout:
            return ThreatIntelResult(matched=False, source="malwarebazaar", raw={"lookup_status": "timeout"})
        except requests.exceptions.RequestException:
            return ThreatIntelResult(matched=False, source="malwarebazaar", raw={"lookup_status": "failed"})

        if resp.status_code == 429:
            return ThreatIntelResult(matched=False, source="malwarebazaar", raw={"lookup_status": "rate_limited"})
        if resp.status_code >= 400:
            return ThreatIntelResult(matched=False, source="malwarebazaar", raw={"lookup_status": "failed"})

        try:
            body = resp.json()
            query_status = body["query_status"]
        except (ValueError, KeyError, TypeError):
            return ThreatIntelResult(matched=False, source="malwarebazaar", raw={"lookup_status": "failed"})

        if query_status == "ok":
            data_list = body.get("data") or []
            entry = data_list[0] if data_list else {}
            return ThreatIntelResult(
                matched=True,
                indicator=file_hash,
                source="malwarebazaar",
                raw={
                    "lookup_status": "ok",
                    "query_status": query_status,
                    "signature": entry.get("signature"),
                    "tags": entry.get("tags"),
                    "first_seen": entry.get("first_seen"),
                    "file_type": entry.get("file_type"),
                },
            )

        # hash_not_found / illegal_hash - a real check was performed and
        # came back clean/invalid, not a transport failure.
        return ThreatIntelResult(
            matched=False,
            indicator=file_hash,
            source="malwarebazaar",
            raw={"lookup_status": "ok", "query_status": query_status},
        )


class RealThreatFoxClient(ThreatIntelClient):
    """Real implementation of abuse.ch's ThreatFox IOC-search API (task
    4.3's "local IOC fallback") - the IP/domain counterpart to
    `RealMalwareBazaarClient` above, same fallback role via
    `FallbackThreatIntelClient`.

    Hits `https://threatfox-api.abuse.ch/api/v1/` (confirmed directly
    against abuse.ch's own current API docs). Unlike MalwareBazaar's
    form-encoded body, ThreatFox's API takes a JSON body. IP/domain-only (no
    hash capability) - `lookup()` short-circuits with no HTTP call when
    `indicators` carries no `ip` (this codebase's `indicators` dict has no
    separate `domain` key yet - see `CachedThreatIntelClient._key()`'s own
    `ip`-then-`hash` priority - so this client currently only ever gets
    exercised via the `ip` key; its own `search_term` field is named
    generically because ThreatFox's API itself accepts either).

    Same never-raise discipline as `RealMalwareBazaarClient`/
    `RealVirusTotalClient`: timeout, connection error, non-2xx, or
    unparseable body all degrade to a disclosed `lookup_status`, never a
    crash. `"no_indicator"` is this client's own "nothing relevant to
    check" case, distinct from a real transport failure - see
    `FallbackThreatIntelClient` below for why that distinction matters.

    **Matched decision**: `query_status == "ok"` with a non-empty `data`
    list - ThreatFox's own convention for "this IOC is a known match."
    `"ok"` with an empty/absent `data` list means a real check was
    performed and came back clean, not a failure.
    """

    BASE_URL = "https://threatfox-api.abuse.ch/api/v1/"

    def __init__(self, auth_key: str = "", timeout: float = 3.0) -> None:
        self.auth_key = auth_key
        self.timeout = timeout
        import requests  # lazy import - see RealXForceClient's own convention

        self._session = requests.Session()
        self._session.headers["Auth-Key"] = auth_key

    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        search_term = indicators.get("ip")
        if not search_term:
            return ThreatIntelResult(matched=False, source="threatfox", raw={"lookup_status": "no_indicator"})

        import requests  # lazy import - see RealXForceClient's own convention

        try:
            resp = self._session.post(
                self.BASE_URL,
                json={"query": "search_ioc", "search_term": search_term, "exact_match": True},
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout:
            return ThreatIntelResult(matched=False, source="threatfox", raw={"lookup_status": "timeout"})
        except requests.exceptions.RequestException:
            return ThreatIntelResult(matched=False, source="threatfox", raw={"lookup_status": "failed"})

        if resp.status_code == 429:
            return ThreatIntelResult(matched=False, source="threatfox", raw={"lookup_status": "rate_limited"})
        if resp.status_code >= 400:
            return ThreatIntelResult(matched=False, source="threatfox", raw={"lookup_status": "failed"})

        try:
            body = resp.json()
            query_status = body["query_status"]
        except (ValueError, KeyError, TypeError):
            return ThreatIntelResult(matched=False, source="threatfox", raw={"lookup_status": "failed"})

        data_list = body.get("data") or []
        if query_status == "ok" and data_list:
            entry = data_list[0]
            return ThreatIntelResult(
                matched=True,
                indicator=search_term,
                source="threatfox",
                raw={
                    "lookup_status": "ok",
                    "query_status": query_status,
                    "malware": entry.get("malware"),
                    "malware_printable": entry.get("malware_printable"),
                    "threat_type": entry.get("threat_type"),
                    "confidence_level": entry.get("confidence_level"),
                    "first_seen": entry.get("first_seen"),
                    "last_seen": entry.get("last_seen"),
                },
            )

        # query_status == "ok" with no matches, or any other non-error
        # status ThreatFox returns - a real check was performed and came
        # back clean, not a transport failure.
        return ThreatIntelResult(
            matched=False,
            indicator=search_term,
            source="threatfox",
            raw={"lookup_status": "ok", "query_status": query_status},
        )


class M4ThreatIntelClient(ThreatIntelClient):
    """Real implementation calling M4, the team's own threat-intel
    enrichment service (vendored into this repo at `m4_threat_intel/` -
    see that package's `app.py` docstring for provenance). Task
    "integrate M4 threat-intel enrichment" (2026-11-21).

    Unlike `RealMalwareBazaarClient`/`RealThreatFoxClient` above (which
    call abuse.ch directly and only cover hash-then-ip respectively), M4
    covers hash/ip/domain in one call, already adds URLhaus (neither of
    our own two clients does), and has its own SQLite cache + client-side
    rate limiting/backoff - so this client does NOT wrap itself in
    `CachedThreatIntelClient`: M4 already caches, and a second cache layer
    on top would just cost extra OpenSearch writes for no benefit.

    Priority order **ip, then hash, then domain** - matches
    `RealVirusTotalClient.lookup()`'s own documented precedent exactly
    (same reasoning: this codebase's `indicators` dict today only ever
    carries `ip`/`hash` from real callers - see
    `ml_pipeline/faust_app/app.py`'s own `score_window()` docstring for
    why it currently calls `lookup({})` with neither; `domain` is
    accepted for forward-compatibility only, once some future track adds
    a real domain IOC source).

    **Matched decision is deliberately narrow**: only M4's own
    `"malicious"` verdict maps to `matched=True`. `"suspicious"` is a
    real hit from a source, but M4's own interface contract
    (`m4_threat_intel`'s original `docs/interface_contract.md`) says it
    explicitly - "don't act on it alone" - and this project's `fuse()`
    already treats `matched=True` as a real corroborating signal that can
    raise `risk_tier`, not just a display hint. `"unknown"`/`"clean"`
    both correctly fall through to `matched=False` too - `"clean"` means
    "on M4's local allowlist," never an authoritative all-clear from
    `fuse()`'s own perspective.

    Same never-raise discipline as every other real client in this
    module: a timeout, connection error, non-2xx, or unparseable body all
    degrade to a disclosed `lookup_status`, never a crash.
    """

    def __init__(self, base_url: str = "http://127.0.0.1:5004", timeout: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        for ioc_type in ("ip", "hash", "domain"):
            value = indicators.get(ioc_type)
            if value:
                return self._enrich(ioc_type, value)
        # No indicators to check at all - no HTTP call made, mirrors every
        # other real client's own short-circuit exactly.
        return ThreatIntelResult(matched=False, source="m4", raw={"lookup_status": "no_indicator"})

    def _enrich(self, ioc_type: str, value: str) -> ThreatIntelResult:
        import requests  # lazy import - see RealXForceClient's own convention

        try:
            resp = requests.post(
                f"{self.base_url}/enrich",
                json={"alert_id": "arm-lookup", "type": ioc_type, "value": value},
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout:
            return ThreatIntelResult(matched=False, source="m4", raw={"lookup_status": "timeout"})
        except requests.exceptions.RequestException:
            return ThreatIntelResult(matched=False, source="m4", raw={"lookup_status": "failed"})

        if resp.status_code != 200:
            return ThreatIntelResult(
                matched=False, source="m4",
                raw={"lookup_status": "failed", "http_status": resp.status_code},
            )

        try:
            body = resp.json()
            verdict = body["verdict"]
        except (ValueError, KeyError, TypeError):
            return ThreatIntelResult(matched=False, source="m4", raw={"lookup_status": "failed"})

        matched = verdict == "malicious"
        return ThreatIntelResult(
            matched=matched,
            indicator=value if matched else None,
            source="m4",
            raw={
                "lookup_status": "ok",
                "verdict": verdict,
                "score": body.get("score"),
                "sources": body.get("sources"),
                "tags": body.get("tags"),
                "cached": body.get("cached"),
                "error": body.get("error"),
                # 2026-12-04: kept for the dashboard's Threat Intelligence
                # page - per-provider answers (abuse.ch MalwareBazaar
                # signature/file type/first seen, ThreatFox IOC count/
                # confidence, URLhaus URL counts; mock_* when M4 runs in
                # MOCK mode) and what was looked up.
                "type": ioc_type,
                "value": value,
                "details": body.get("details"),
                "enriched_at": body.get("enriched_at"),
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


_TI_DETAIL_KEYS = (
    "signature", "file_type", "first_seen", "ioc_count", "confidence_level",
    "url_count", "urls_online", "note",
)


def threat_intel_summary(result: ThreatIntelResult) -> Optional[Dict[str, Any]]:
    """Compact, JSON-safe record of a matched lookup, carried on the ARM
    trigger as `threat_intel` so the dashboard can show where the match came
    from (2026-12-04). Only the provider fields worth showing are kept -
    never raw provider bodies. None when nothing matched."""
    if not result.matched:
        return None
    raw = result.raw or {}
    providers = []
    for d in raw.get("details") or []:
        if not isinstance(d, dict):
            continue
        entry: Dict[str, Any] = {
            "provider": d.get("provider"),
            "status": d.get("status"),
            "score": d.get("score"),
            "tags": list(d.get("tags") or [])[:10],
        }
        services = ((d.get("details") or {}).get("services") or {}) if isinstance(d.get("details"), dict) else {}
        if services:
            entry["services"] = {
                name: {k: v for k, v in (svc or {}).items() if k in _TI_DETAIL_KEYS or k == "status"}
                for name, svc in services.items()
            }
        elif isinstance(d.get("details"), dict):
            entry.update({k: v for k, v in d["details"].items() if k in _TI_DETAIL_KEYS})
        if d.get("error"):
            entry["error"] = d.get("error")
        providers.append(entry)
    return {
        "indicator": result.indicator,
        "indicator_type": raw.get("type"),
        "source": result.source,
        "verdict": raw.get("verdict"),
        "score": raw.get("score"),
        "sources": raw.get("sources") or [],
        "tags": raw.get("tags") or [],
        "cached": raw.get("cached"),
        "enriched_at": raw.get("enriched_at"),
        "providers": providers,
    }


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


def reputation_tier(xforce_score: Optional[int], matched: bool) -> str:
    """Maps VirusTotal's real vendor-detection count (`xforce_score` -
    legacy field name, see `OpenSearchThreatIntelCache`'s own docstring -
    `last_analysis_stats.malicious`) onto a 4-level reputation scale for
    the dashboard's Threat Intelligence screen (task B1.2). This is a
    disclosed threshold DESIGN choice, not a value VirusTotal itself
    returns - `ThreatIntelResult` only ever exposed a binary `matched`
    flag before this; the thresholds below (0 / 1-3 / 4+) are a common,
    reasonable VT-community heuristic, not an authoritative scale this
    project invented data to support.

    "unknown" when no vendor-count data exists at all (xforce_score is
    None) - e.g. a result that came from the local IOC fallback
    (MalwareBazaar/ThreatFox, task 4.3's local fallback) rather than
    VirusTotal, which carries no comparable vendor-count field. Never
    silently treated as "clean" - that would be fabricating a favorable
    result for an indicator this project never actually scored.
    """
    if xforce_score is None:
        return "unknown"
    if not matched and xforce_score <= 0:
        return "clean"
    if xforce_score <= 3:
        return "suspicious"
    return "malicious"


class ThreatIntelListingReader(ABC):
    """Abstract read-only listing over cached threat-intel lookups - the
    Threat Intelligence screen's real backend support (task B1.2). A
    DIFFERENT concern from `ThreatIntelCache` (get/put by a single
    (ioc_type, ioc_value) key, used by the live detection pipeline): this
    lists/searches the whole cache for display, backed by a separate,
    read-only credential (THREAT_INTEL_READ_OPENSEARCH_* - see
    backend/app.py's `_default_threat_intel_listing_reader()`), never the
    write-capable `threat_intel_cache_role` run_irdp.py's own pipeline
    uses. One ABC, one real implementation, one null, mirroring every
    other real-client ABC in this codebase.
    """

    @abstractmethod
    def list(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        """Returns {"items": [...], "total": int}. Each item is a plain
        dict of the real cached fields (ioc_type, ioc_value, matched,
        indicator, source, xforce_score, malware_family, threat_category,
        lookup_status, cache_expiry, reputation_tier) - never raises for
        an ordinary "can't reach the indexer" failure; degrades to an
        empty, zero-total result, same never-raise discipline every other
        real client here follows."""


class NullThreatIntelListingReader(ThreatIntelListingReader):
    """Real no-op - an empty, honest "no data" result. The live default
    until THREAT_INTEL_READ_OPENSEARCH_* is configured."""

    def list(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        return {"items": [], "total": 0}


class OpenSearchThreatIntelListingReader(ThreatIntelListingReader):
    """Real implementation - `_search` against the same single,
    non-rotating `ai-rdr-threat-intel-cache` index `OpenSearchThreatIntelCache`
    writes (see its own docstring for why it's non-rotating), sorted by
    `cache_expiry` descending as a recency proxy (the cache doc shape has
    no separate "cached_at" field - a freshly-cached entry's expiry is
    later than an old one's, assuming a consistent TTL, which this
    project's own `CachedThreatIntelClient` call sites always use)."""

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
        import requests  # lazy import - see RealXForceClient's own convention

        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify_ssl

    def list(self, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        import requests  # lazy import - see RealXForceClient's own convention

        try:
            resp = self._session.get(
                f"https://{self.host}:{self.port}/{self.index}/_search",
                json={
                    "from": offset,
                    "size": limit,
                    "sort": [{"cache_expiry": "desc"}],
                },
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout:
            log.warning("Threat-intel listing query timed out against %s:%s", self.host, self.port)
            return {"items": [], "total": 0}
        except requests.exceptions.RequestException:
            log.warning("Threat-intel listing query failed against %s:%s", self.host, self.port)
            return {"items": [], "total": 0}

        if resp.status_code == 404:
            # Index not created yet - cache is genuinely empty, not a
            # failure (OpenSearchThreatIntelCache creates it lazily on
            # first put()).
            return {"items": [], "total": 0}
        if resp.status_code >= 400:
            log.warning("Threat-intel listing query returned HTTP %d", resp.status_code)
            return {"items": [], "total": 0}

        try:
            body = resp.json()
            hits = body["hits"]["hits"]
            total = body["hits"]["total"]["value"]
        except (ValueError, KeyError, TypeError):
            log.warning("Threat-intel listing query returned an unparseable body")
            return {"items": [], "total": 0}

        items = []
        for hit in hits:
            doc = hit.get("_source", {})
            items.append(
                {
                    "ioc_type": doc.get("ioc_type"),
                    "ioc_value": doc.get("ioc_value"),
                    "matched": bool(doc.get("matched", False)),
                    "indicator": doc.get("indicator"),
                    "source": doc.get("source"),
                    "xforce_score": doc.get("xforce_score"),
                    "malware_family": doc.get("malware_family"),
                    "threat_category": doc.get("threat_category"),
                    "lookup_status": doc.get("lookup_status"),
                    "cache_expiry": doc.get("cache_expiry"),
                    "reputation_tier": reputation_tier(doc.get("xforce_score"), bool(doc.get("matched", False))),
                }
            )
        return {"items": items, "total": total}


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


class FallbackThreatIntelClient(ThreatIntelClient):
    """Composes one primary `ThreatIntelClient` with an ordered list of
    fallback clients - task 4.3's "local IOC fallback" (task-breakdown.md's
    own wording), giving `AVAIL-1.2`'s degraded-mode requirement a real
    mechanism beyond "retry": when the primary (normally `VirusTotal` via
    `CachedThreatIntelClient`) comes back in a transport-degraded state
    (`lookup_status` of `"timeout"`/`"rate_limited"`/`"failed"`), this tries
    each fallback in order (normally `RealMalwareBazaarClient` then
    `RealThreatFoxClient` - see each one's own docstring for why this
    project's abuse.ch integration counts as a real, if less rate-limited,
    external source rather than a fully offline static dataset: both their
    APIs now mandate an `Auth-Key`, confirmed directly against abuse.ch's
    own current docs, which `trimester-plan.md`'s earlier "static IOC
    cache" language predates and task-breakdown.md's later "via free
    Auth-Key" wording supersedes).

    **The real distinction this class has to make, not just "try the next
    one on any non-match"**: a fallback's own `lookup_status` of
    `"no_indicator"` (it has nothing relevant to check at all - e.g.
    `RealMalwareBazaarClient` given only an `ip`, no `hash`) is NOT the same
    as a real, if clean, check (`"ok"`, matched or not) or a real failure
    (`"timeout"`/`"rate_limited"`/`"failed"`). A `"no_indicator"` fallback is
    skipped entirely (it contributes nothing, so trying the next fallback is
    correct); an `"ok"` fallback result is returned immediately (a real
    check was performed - don't keep asking other sources once one
    actually answered); a degraded fallback result is remembered as the
    current best answer but iteration continues to the next fallback.

    If every fallback either skips (`"no_indicator"`) or degrades, and none
    produced a real `"ok"` result, this returns the LAST fallback's own
    degraded result if at least one fallback was actually relevant to the
    indicators given (more current/informative than the primary's own,
    earlier failure), or - if no fallback had anything relevant to check at
    all - the primary's own original degraded result, unchanged. Either way,
    this never raises and never fabricates a match; the worst case is
    exactly the same disclosed degraded-but-not-crashed state every real
    `ThreatIntelClient` in this codebase already guarantees on its own.

    Caching note: only the primary is expected to be wrapped in a
    `CachedThreatIntelClient` (see `run_irdp.py`'s own wiring) - the
    fallback clients are deliberately NOT cached here, to avoid a cache-key
    collision risk (`OpenSearchThreatIntelCache`'s doc id is
    `"{ioc_type}:{ioc_value}"`, with no per-source component, so a second
    cache layer over a DIFFERENT source for the same ioc_type/value could
    silently shadow or be shadowed by the primary's own cached entry). Out
    of scope for this task to fix; disclosed here rather than silently
    wrapping a second client in the same shared cache.
    """

    DEGRADED_STATUSES = frozenset({"timeout", "rate_limited", "failed"})

    def __init__(self, primary: ThreatIntelClient, fallbacks: List[ThreatIntelClient]) -> None:
        self.primary = primary
        self.fallbacks = fallbacks

    @classmethod
    def _is_degraded(cls, result: ThreatIntelResult) -> bool:
        status = (result.raw or {}).get("lookup_status") if result else None
        return status in cls.DEGRADED_STATUSES

    def lookup(self, indicators: Dict[str, Any]) -> ThreatIntelResult:
        primary_result = self.primary.lookup(indicators)
        if not self._is_degraded(primary_result):
            return primary_result

        last_result = primary_result
        for fallback in self.fallbacks:
            fb_result = fallback.lookup(indicators)
            status = (fb_result.raw or {}).get("lookup_status")
            if status == "no_indicator":
                continue
            last_result = fb_result
            if status == "ok":
                return fb_result
        return last_result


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
# Zero-day signal seam (task 3.3b; task-breakdown.md's own "DECIDED: in
# scope" note) - mirrors NetworkSignalSource/ThreatIntelClient's exact
# pattern: one ABC, one real implementation (loads the trained
# IsolationForest from pipeline.training.zero_day's own registry, never
# retrains/touches training code), one no-op default, one fake for tests.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ZeroDayResult:
    """One zero-day check's outcome. Deliberately minimal, mirroring
    NetworkSignalResult's own shape:

    matched - True iff the entity's own FEATURE_COLUMNS vector was judged
              anomalous against the benign-only-trained IsolationForest
              (pipeline.training.zero_day.CHOSEN_CONTAMINATION's own
              decision boundary). False (not None) is the normal
              "checked, clean" result.
    score   - the real, signed IsolationForest anomaly score
              (pipeline.training.zero_day.anomaly_score()'s own convention:
              higher = more anomalous, no fixed bound) - for the dashboard
              note and audit trail. None when matched is False.
    source  - free-text provenance ("isolation_forest" for a real check,
              "fake" for test fixtures) - never used for control flow.
    raw     - reserved for future detail (mirrors ThreatIntelResult/
              NetworkSignalResult's own "detail lives in raw" convention) -
              currently always None; this model has no per-heuristic
              breakdown the way network's three heuristics do.
    """

    matched: bool
    score: Optional[float] = None
    source: str = "unknown"
    raw: Optional[Dict[str, Any]] = None


class ZeroDaySource(ABC):
    """Abstract zero-day check, mirroring NetworkSignalSource exactly."""

    @abstractmethod
    def check(self, ml_detection: Dict[str, Any]) -> ZeroDayResult:
        """Check `ml_detection` (the SAME ai-rdr-ml-detections-*-shaped dict
        fuse()'s own first argument already is - backend/ml_scoring.py's
        score_windows() already denormalizes every FEATURE_COLUMNS value
        onto it, task "human-feedback training loop", 2026-10-15) for
        zero-day anomaly. Must return a ZeroDayResult, never raise for an
        ordinary "nothing suspicious" result (only for a genuine backend
        failure - same never-raise discipline every other real client in
        this codebase already follows)."""


class NullZeroDaySource(ZeroDaySource):
    """Real, no-op `ZeroDaySource` implementation - mirrors
    NullNetworkSignalSource/NullThreatIntelClient exactly. Always returns
    an unmatched result, so every real fused result produced through this
    source is identical to pre-task-3.3b behavior."""

    def check(self, ml_detection: Dict[str, Any]) -> ZeroDayResult:
        return ZeroDayResult(matched=False, source="none configured")


# Lazily resolved at import time (not inside the class, so a test can
# monkeypatch ZERO_DAY_REGISTRY_DIR before constructing
# SklearnZeroDaySource, same seam style backend/ml_scoring.py's own
# REGISTRY_DIR constant already gives callers).
_ZERO_DAY_MODEL_VERSION = "v2"
# v1 -> v2 (2026-11-01, planning/model-methodology-review-progress.md): retrained on
# the same new 10-feature schema as backend/ml_scoring.py's v4 -> v5 move - v1 was
# trained on 8 features and would crash with a shape mismatch against this version's
# live input otherwise.
ZERO_DAY_REGISTRY_DIR = Path(__file__).resolve().parent.parent / "models" / "zero_day_registry" / _ZERO_DAY_MODEL_VERSION


class SklearnZeroDaySource(ZeroDaySource):
    """Real, LIVE-DEFAULT implementation - loads the trained IsolationForest
    from `pipeline.training.zero_day`'s own registry (joblib, read-only;
    never retrains or touches training code, same read-only discipline
    `backend/ml_scoring.py`'s own `_load_models()` already follows for the
    main ensemble) and scores `ml_detection`'s own `FEATURE_COLUMNS` values.

    **Real, disclosed evaluation finding** (see `pipeline/training/
    zero_day.py`'s own module/function docstrings and `planning/
    zero-day-layer-spec.md` for the full writeup): separation between real
    ransomware and real benign held-out test rows is MUCH weaker in the
    live-telemetry-shaped feature subspace (no real `entropy_score` - true
    of all live production data) than in the offline-research-dataset-only
    rich subspace. This is a genuine, modest, best-effort third signal in
    production - not a strong standalone detector - matching
    task-breakdown.md S3.3b's own explicit "best-effort, lower priority"
    framing exactly, not oversold here.

    Missing `FEATURE_COLUMNS` values in `ml_detection` (any live window
    that doesn't carry byte-level entropy - the normal case, not an error)
    become real NaN, never imputed - same "preserve real NaNs, IsolationForest
    handles them natively (confirmed directly, sklearn>=1.4)" discipline
    `pipeline/training/model.py`'s own module docstring already established
    for RF/XGBoost.
    """

    def __init__(self, model_dir: Optional[str] = None) -> None:
        self.model_dir = model_dir or str(ZERO_DAY_REGISTRY_DIR)
        self._clf = None  # lazy-loaded on first check(), not at construction

    def _load(self):
        if self._clf is None:
            import joblib  # lazy import - see OpenSearchThreatIntelCache's own convention

            self._clf = joblib.load(f"{self.model_dir}/isolation_forest.joblib")
        return self._clf

    def check(self, ml_detection: Dict[str, Any]) -> ZeroDayResult:
        from pipeline.training.dataset import FEATURE_COLUMNS
        from pipeline.training.zero_day import anomaly_score

        try:
            clf = self._load()
        except OSError:
            # Model artifact not present on this host - degrade to clean,
            # same "no data yet" convention every other real client in this
            # codebase follows, never a crash.
            return ZeroDayResult(matched=False, source="isolation_forest", raw={"error": "model not loaded"})

        row = [ml_detection.get(col) for col in FEATURE_COLUMNS]
        import numpy as np  # lazy import - only needed on this real-scoring path

        X = np.array([row], dtype="float64")
        matched = bool(clf.predict(X)[0] == -1)
        score = float(anomaly_score(clf, X)[0])

        return ZeroDayResult(
            matched=matched,
            score=score if matched else None,
            source="isolation_forest",
            raw=None,
        )


# ---------------------------------------------------------------------------
# Final Detection Architecture doc's PID-correlation model (added
# 2026-11-07, user-directed - "AI-RDR_Final_Detection_Architecture.docx",
# v1.0, 5 Nov 2026, consolidating the Decision Model Recommendation /
# Decision Policy / M5 Fusion Spec documents).
#
# Real, confirmed architecture mismatch this section addresses (verified
# directly against this module and backend/arm.py, not re-derived from the
# doc alone): today, honey-file triggers bypass `fuse()` entirely -
# `backend/arm.py`'s `select_playbook()` special-cases them straight to
# PB-04 (critical tier, unconditional `isolate_host`) before `risk_tier` is
# ever consulted, with no process identified at all. The doc's hard rule
# is the opposite: honey-file carries no PID, so it can only ever
# corroborate a PID-bearing signal by the coarse proxy of same host/time
# window (a "possible link"), never confirmed same-process attribution -
# and containment must never be justified by honey-file alone.
#
# Scope of this pass, deliberately conservative (this is a live,
# production-connected system - ARM's isolate_host/terminate_process
# actions reach real VMs): this section implements the correlation engine
# and the doc's 3-tier (Normal/Suspicious/High Risk) + containment-
# eligibility verdict as NEW, ADDITIVE output - `fuse()`'s existing
# `risk_tier`/`arm_signals` fields and every existing caller/test keep
# working byte-for-byte unchanged (same backward-compatibility contract
# `network_signal_result`/`zero_day_result` already established). Routing
# `select_playbook()`/`arm.py`'s honey-file bypass through this verdict
# instead is a deliberate, NOT-done-here follow-up: the doc itself (§10.2)
# flags the contested tier and whether single-signal containment is ever
# permitted as open questions needing team + supervisor sign-off before
# this is final - wiring it into live routing before that sign-off would
# ship an unapproved safety-logic change. Until that follow-up lands,
# `detection_model` below is informational/dashboard-facing only.
#
# UPDATE, 2026-12-01: the paragraph above ("honey-file carries no PID...
# exactly ONE live PID-bearing source") was true when this section was
# first written but is now STALE - ansible-devops-staff's
# run_m3_watcher.py gained its own real PID attribution on 2026-11-29
# (`_correlate_with_falco()`, querying Falco's own eBPF process fields for
# the same touch M3 observed), and that PID now reaches this module too
# (backend/arm.py's `_honeyfile_detection_model()` passes `trigger.get(
# "process_id")` into `HoneyFileEvidence.process_id` below - the real gap
# this exact fix closes, found live 2026-12-01 investigating why the
# dashboard always showed "no corroborating PID-bearing signal" even when
# M3 HAD already resolved a real PID).
#
# `correlate_honeyfile()` therefore now has TWO possible PID-bearing
# signals, not one: `honeyfile_evidence.process_id` (M3's own direct,
# single-touch Falco correlation - real attribution for the SAME event,
# not a coarse proxy) and `ml_detection.process_id` (the separate,
# windowed ML path's own process_id, a coarse host/time proxy as before).
# "confirmed_same_process" is reachable for real now: when both signals
# independently agree on the same PID. When only M3's own PID is known
# (the common case - the ML path's 30s+ window usually hasn't closed yet
# by the time M3's sub-second trigger reaches ARM), that's "possible_link"
# on a REAL, direct attribution, not the old "no PID-bearing signal at
# all" - still honestly not independently CONFIRMED (one source only),
# but a materially different and more accurate claim than before this
# fix. honeyfile_evidence.process_id defaults to None, so any caller that
# doesn't pass it (older tests, a future M3-less honey-file source)
# degrades to exactly the pre-2026-12-01 behavior below, unchanged.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HoneyFileEvidence:
    """One honey-file detection's own evidence, shaped for the correlation
    step below.

    `process_id` (added 2026-12-01): UPDATE to this class's own original
    docstring, which used to say honey-file evidence "deliberately carries
    NO process_id field at all... M3's real output has never captured a
    PID for a honey-file access." That was true when this class was first
    written but is now stale - ansible-devops-staff's run_m3_watcher.py
    gained real PID attribution on 2026-11-29 via `_correlate_with_falco()`
    (querying Falco's own eBPF process fields for the SAME touch M3
    observed, not a guess). This field carries exactly that - a real,
    single-touch process identification tied to the honey-file event
    itself - distinct from `ml_detection.process_id`'s own coarse host/time
    proxy in `correlate_honeyfile()` below. Optional, defaulting to None:
    a caller that can't resolve one (M3's own correlation window missing a
    match, or any future honey-file source with no PID at all) degrades to
    exactly the pre-2026-12-01 behavior, not a crash or a fabricated value.

    triggered - True iff a honey-file alert actually fired for this entity.
                False is the normal "no honey-file activity" case.
    host_id   - the host the touched decoy lives on (Wazuh agent name/id).
    timestamp - the real honey-file alert's own timestamp (ISO-8601 UTC -
                see backend/arm.py's own note that Wazuh's active-response
                payload sets `trigger_timestamp` from the real alert, not
                "now").
    file_path - the touched decoy's path, when known.
    process_id - the honey-file watcher's OWN correlated PID for this exact
                 touch (M3's Falco correlation today), when resolved.
    """

    triggered: bool
    host_id: Optional[str] = None
    timestamp: Optional[str] = None
    file_path: Optional[str] = None
    process_id: Optional[int] = None


@dataclass(frozen=True)
class HoneyFileCorrelation:
    """Outcome of `correlate_honeyfile()` below.

    outcome - one of:
        "confirmed_same_process" - the same PID appears in >=2 independent
            PID-bearing signals. UPDATE 2026-12-01: reachable for real now
            that `HoneyFileEvidence.process_id` exists (M3's own Falco
            correlation) - when it agrees with `ml_detection.process_id`,
            that's two independent sources confirming the same process.
            Previously documented as structurally unreachable via
            honey-file alone (true before that field existed); see the
            module-level note above for the full history.
        "possible_link" - EITHER (a) honey-file's own correlated PID
            (HoneyFileEvidence.process_id) was resolved, a real single-
            source attribution for this exact touch, just not
            independently confirmed by a second signal; OR (b, the
            original/pre-2026-12-01 meaning) honey-file evidence and a
            separate PID-bearing signal share a host, within the
            correlation window - corroborating context only, explicitly
            NOT process attribution. `note` always says which.
        "no_link" - no honey-file evidence, no PID-bearing signal of
            EITHER kind to correlate against, a different host, or
            outside the correlation window.
    note - human-readable explanation, for the dashboard/case-explanation
           fields the doc's §8 describes ("same host and window only -
           process NOT confirmed").
    """

    outcome: str
    note: str


#: Correlation window for the honey-file "possible link" proxy (host +
#: time, optionally directory per the doc's §3.2 - directory is not
#: implemented here: this codebase's honey-file registry
#: (`/tmp/honeyfile_registry.json`, confirmed in backend/aicm.py's own
#: CAMPAIGN_LINK_FIELDS docstring) has no directory-grouping concept
#: separate from the file's own full path, so adding one would be a new,
#: separate design decision, not a free extension of this rule).
#: DISCLOSED JUDGMENT CALL, same category as DEFAULT_THRESHOLD/
#: _EXFIL_RECENT_WINDOW_SECONDS above - the doc's own §10.2 explicitly
#: lists "the time-window length" as needing team calibration, not fixed
#: here. 120s picked as a starting point: generous enough to catch a
#: honey-file touch and the ML window that observed the same burst of
#: activity (ML windows are WINDOW_SEC=30s per backend/ml_scoring.py),
#: tight enough that two genuinely unrelated events an hour apart aren't
#: linked.
DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS = 120.0


def _parse_iso_ts(ts: str) -> datetime:
    """Same fix as backend/ml_scoring.py's own `_parse_ts` (real bug found
    live, 2026-10-29): `datetime.fromisoformat()` only accepts a
    colon-separated UTC offset ("+00:00") from Python 3.11 onward, but a
    zero-padded ISO-8601 string with a bare "Z" needs that colon inserted
    first. Duplicated here deliberately rather than importing
    ml_scoring.py's private `_parse_ts` across module boundaries - small,
    self-contained, and this module already parses no timestamps anywhere
    else, so one local helper is clearer than a cross-module private
    import."""
    ts = ts.replace("Z", "+00:00")
    ts = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts)
    return datetime.fromisoformat(ts)


def correlate_honeyfile(
    honeyfile_evidence: Optional[HoneyFileEvidence],
    ml_detection: Optional[Dict[str, Any]],
    *,
    window_seconds: float = DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS,
) -> HoneyFileCorrelation:
    """The doc's §3.2/§3.6 correlation rule.

    UPDATE, 2026-12-01: originally written against the one real PID-
    bearing signal this codebase had at the time (`ml_detection`) -
    `honeyfile_evidence.process_id` is a second, independent one now (see
    `HoneyFileEvidence`'s own docstring for the full history: M3's own
    Falco correlation, added 2026-11-29, reaches this function via
    backend/arm.py's `_honeyfile_detection_model()` as of this fix).
    Checked FIRST, before the original ml_detection-only path below, which
    stays byte-for-byte unchanged for a caller that never resolves one
    (`honeyfile_evidence.process_id is None` - the only case that still
    reaches it). Never raises - a missing/unparseable timestamp degrades
    to "can't disprove a link" (see below), never a crash, matching every
    other real function in this module's never-raise discipline.
    """
    if honeyfile_evidence is None or not honeyfile_evidence.triggered:
        return HoneyFileCorrelation("no_link", "no honey-file evidence for this entity")

    hf_pid = honeyfile_evidence.process_id
    if hf_pid is not None:
        ml_host = ml_detection.get("host_id") if ml_detection else None
        ml_pid = ml_detection.get("process_id") if ml_detection else None
        same_host = (
            honeyfile_evidence.host_id is None or ml_host is None or honeyfile_evidence.host_id == ml_host
        )
        if same_host and ml_pid is not None and hf_pid == ml_pid:
            return HoneyFileCorrelation(
                "confirmed_same_process",
                f"honey-file's own Falco-correlated PID {hf_pid} matches the separate ML-scored "
                "window's PID - two independent PID-bearing signals agree on the same process",
            )
        return HoneyFileCorrelation(
            "possible_link",
            f"honey-file access directly correlated with PID {hf_pid} via Falco's own eBPF process "
            "attribution (M3's inotify watcher) - a real, single-source process identification for "
            "this exact touch, not yet independently confirmed by a second signal",
        )

    # honeyfile_evidence.process_id is None - the pre-2026-12-01 path,
    # unchanged: fall back to the coarse host/time proxy against
    # ml_detection, the only PID-bearing signal available in that case.
    ml_host = ml_detection.get("host_id") if ml_detection else None
    ml_pid = ml_detection.get("process_id") if ml_detection else None
    if ml_host is None or ml_pid is None:
        return HoneyFileCorrelation(
            "no_link",
            "honey-file triggered but no PID-bearing signal is available to correlate against",
        )

    if honeyfile_evidence.host_id is not None and honeyfile_evidence.host_id != ml_host:
        return HoneyFileCorrelation(
            "no_link",
            f"honey-file host {honeyfile_evidence.host_id!r} differs from the PID-bearing signal's host {ml_host!r}",
        )

    hf_ts = honeyfile_evidence.timestamp
    ml_ts = ml_detection.get("window_start_at") if ml_detection else None
    if hf_ts and ml_ts:
        try:
            delta = abs((_parse_iso_ts(hf_ts) - _parse_iso_ts(ml_ts)).total_seconds())
        except (ValueError, TypeError):
            delta = None  # unparseable - can't disprove a link, fall through
        if delta is not None and delta > window_seconds:
            return HoneyFileCorrelation(
                "no_link",
                f"honey-file and the PID-bearing signal are {delta:.0f}s apart, outside the "
                f"{window_seconds:.0f}s correlation window",
            )

    # Same host, within window (or timestamps unavailable to disprove it) -
    # a possible link. NEVER "confirmed_same_process" in THIS branch
    # specifically: it's only reached when honey-file's own process_id is
    # None, so the strongest this path can say is the doc's own coarse
    # host/time proxy - never true process attribution. (The hf_pid-is-not-
    # None branch above this one can reach confirmed_same_process for real.)
    return HoneyFileCorrelation(
        "possible_link",
        f"honey-file access on {ml_host} within {window_seconds:.0f}s of PID {ml_pid}'s activity window - "
        "corroborating context only, process NOT confirmed (honey-file carries no PID)",
    )


@dataclass(frozen=True)
class DetectionModelVerdict:
    """The doc's Final Detection Model verdict (§4/§5) - additive output,
    separate from `fuse()`'s own pre-existing `risk_tier` 4-tier field
    (see the module-level note above for why both coexist rather than one
    replacing the other in this pass).

    tier                 - "normal" | "suspicious" | "high_risk" (the
                            doc's exact 3 levels, §4.3).
    containment_eligible  - per §5.4: True only when BOTH (a) a process is
                            reliably identified by a PID-bearing signal
                            AND (b) policy permits for this case. (b) is
                            the `allow_single_signal_containment` flag
                            below for any case that is not a confirmed
                            same-process corroboration - default False,
                            matching this project's own already-stated
                            conservative posture (task-breakdown.md §4.5:
                            "gate any disruptive action behind approval...
                            during development/testing").
    correlation           - the `HoneyFileCorrelation` this verdict was
                             computed from (always present, even when
                             honey-file never fired - "no_link" with an
                             explanatory note, never silently omitted).
    note                  - one-line plain-language explanation, for the
                             doc's §8 "decision explanation" dashboard
                             field.
    """

    tier: str
    containment_eligible: bool
    correlation: HoneyFileCorrelation
    note: str


def final_detection_model(
    ml_detection: Optional[Dict[str, Any]],
    threat_intel_result: Optional[ThreatIntelResult],
    honeyfile_evidence: Optional[HoneyFileEvidence] = None,
    *,
    threshold: float = DEFAULT_THRESHOLD,
    allow_single_signal_containment: bool = False,
    correlation_window_seconds: float = DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS,
) -> DetectionModelVerdict:
    """Implements the doc's §5.2 decision table + §5.3's own "recommended
    (safer) resolution" for the one contested row, exactly as directed:
    "honey-file + high ML, same host and time only" stays high-priority
    Suspicious, not automatic High Risk - because the honey-file link is
    only ever a possible_link (never confirmed), and this codebase has no
    second independent PID-bearing source to ever produce
    confirmed_same_process today (see the module-level note above).

    `allow_single_signal_containment` is the doc's own open §10.2 policy
    question ("whether single-signal containment is ever permitted"),
    made an explicit, named, defaulted-OFF parameter here rather than a
    hardcoded assumption either way - the team/supervisor sign-off this
    doc calls for is exactly what should flip it, not a code change deep
    inside this function.

    Decision table (doc §5.2/§7, mapped onto this codebase's real
    signals):

        no honey-file, no ML signal, no threat-intel match
            -> normal, not containment-eligible

        honey-file only (no PID-bearing signal at all)
            -> suspicious, not containment-eligible
               (no process identified - §5.4's condition (a) fails)

        ML only (ml_score >= threshold, carries a PID; no honey-file,
        no threat-intel match)
            -> suspicious; containment-eligible = allow_single_signal_
               containment (a process IS identified, but by one single,
               evadable signal - §5.6/§5.7's own reasoning)

        honey-file + ML, possible_link (same host/window, not confirmed)
            -> suspicious (the doc's §5.3 recommended safer reading, not
               automatic high_risk); containment-eligible =
               allow_single_signal_containment (ML's own PID still
               applies condition (a); the honey-file corroboration does
               NOT independently justify escalating past that gate)

        threat-intel match, no PID-bearing signal identified
            -> suspicious ("a lone, context-free IOC is Suspicious +
               Review" - §5.2), not containment-eligible

        threat-intel match on a PID a PID-bearing signal (ML or honey-
        file) already identified (added 2026-12-02 - see this row's own
        implementation comment for the full reasoning)
            -> high_risk, containment-eligible unconditionally (same
               posture as confirmed_same_process below, not gated by
               allow_single_signal_containment - a verified-bad external
               indicator is not an evadable single behavioral heuristic)

        confirmed_same_process (>= 2 independent PID-bearing signals share
        the same PID - reachable for real as of 2026-12-01 via
        HoneyFileEvidence.process_id/M3's own Falco correlation; see the
        module-level note above for the full history)
            -> high_risk, containment-eligible (through the existing
               human-approval gate for disruptive playbooks - this
               function never bypasses that, it only decides tier/
               eligibility)

    Scope note, 2026-12-01: `containment_eligible`'s own condition (a) in
    the "everything else lands in Suspicious" branch below still checks
    `ml_has_pid` specifically, not honey-file's own `process_id` too -
    deliberately left as-is here. This fix's own scope is the correlation
    OUTCOME/note (why the dashboard always said "no corroborating PID-
    bearing signal" even when M3 had one) - widening condition (a) itself
    to also recognize a single-source M3 PID is a real, separate policy
    question (same category as `allow_single_signal_containment` - see
    the doc's own §10.2) this task was not asked to resolve, and this
    field is already disclosed above as informational/dashboard-facing
    only, not wired into real auto-execution (PB-FAST-CONTAIN's own gate
    in backend/arm.py checks `trigger.process_id` directly, independent
    of this verdict entirely).
    """
    correlation = correlate_honeyfile(honeyfile_evidence, ml_detection, window_seconds=correlation_window_seconds)

    ml_score = ml_detection.get("anomaly_score") if ml_detection else None
    ml_above_threshold = ml_score is not None and ml_score >= threshold
    ml_has_pid = bool(ml_detection and ml_detection.get("process_id") is not None)
    ti_matched = bool(threat_intel_result and threat_intel_result.matched)
    honeyfile_triggered = bool(honeyfile_evidence and honeyfile_evidence.triggered)

    if correlation.outcome == "confirmed_same_process":
        return DetectionModelVerdict(
            tier="high_risk",
            containment_eligible=True,
            correlation=correlation,
            note="confirmed same-process corroboration across independent PID-bearing signals",
        )

    # Real gap closed 2026-12-02 ("wire-threat-intel-into-honeyfile-
    # fusion"): threat_intel_result was always accepted as a parameter
    # here, but until this fix nothing below ever let ti_matched escalate
    # past Suspicious when a process HAD been identified - a real
    # malicious-hash match (M4, against the exact process honeyfile/ML
    # already flagged) was computed and then silently discarded by the
    # fallthrough logic just below. A verified-bad external indicator on
    # an identified process is at least as strong a corroborating signal
    # as a second independent PID-bearing BEHAVIORAL source
    # (confirmed_same_process, just above) - backend/aicm.py's own
    # reasoning already treats an external, verified-bad threat-intel
    # indicator as "a materially stronger linking signal" than host/time
    # proximity alone, so this bypasses allow_single_signal_containment
    # the same way confirmed_same_process does, not the lesser "single
    # evadable behavioral signal" gate below - ground truth from an
    # external authority is not an evadable heuristic.
    #
    # Deliberately requires a PID to already be identified (by ML or by
    # honeyfile's own process_id - either one): a threat-intel match with
    # no process to contain stays on the existing "lone IOC" row further
    # below, since there is nothing to act on yet.
    honeyfile_has_pid = bool(honeyfile_evidence and honeyfile_evidence.process_id is not None)
    if ti_matched and (ml_has_pid or honeyfile_has_pid):
        return DetectionModelVerdict(
            tier="high_risk",
            containment_eligible=True,
            correlation=correlation,
            note=f"threat-intel confirmed malicious ({threat_intel_result.indicator}) on an identified process - independently corroborated",
        )

    if not honeyfile_triggered and not ml_above_threshold and not ti_matched:
        return DetectionModelVerdict(
            tier="normal",
            containment_eligible=False,
            correlation=correlation,
            note="no credible evidence",
        )

    # Everything else lands in Suspicious per the doc's own table - no
    # combination of signals this codebase can actually produce today
    # reaches High Risk (see the module-level note). Containment
    # eligibility still requires a reliably-identified process (condition
    # (a)) AND the single-signal policy flag (condition (b)) - honey-file
    # corroboration, confirmed or merely possible, never substitutes for
    # either on its own.
    containment_eligible = (ml_above_threshold and ml_has_pid and allow_single_signal_containment)

    if honeyfile_triggered:
        # Real gap fixed 2026-12-01: this used to hardcode "honey-file +
        # ML signal..." / "no corroborating PID-bearing signal..." prefixes
        # that assumed the only possible PID-bearing source was
        # ml_detection - wrong as of M3's own Falco correlation (see
        # correlate_honeyfile()'s own docstring). correlation.note is now
        # self-descriptive for every outcome (M3-direct possible_link,
        # ML-proxy possible_link, confirmed_same_process, or genuine
        # no_link) - no caller-side prefix needed, and the old prefixes
        # would actively mislead for an M3-only PID (no ML signal involved
        # at all).
        note = correlation.note
    elif ml_above_threshold:
        note = f"single ML signal (anomaly_score={ml_score:.2f}) - evadable, not independently corroborated"
    else:
        note = "threat-intel match with no PID-bearing signal identified - context-free IOC"

    return DetectionModelVerdict(
        tier="suspicious",
        containment_eligible=containment_eligible,
        correlation=correlation,
        note=note,
    )


# ---------------------------------------------------------------------------
# Burst corroboration (task "investigate the ML burst-detection gap",
# 2026-11-24) - closes a real, confirmed gap found live via the Atomic Red
# Team T1486 test: ml_scoring.py/pipeline/features/windowing.py score
# strictly per (host_id, process_id) - confirmed directly by reading both
# files, zero cross-process awareness anywhere in that path. A real
# per-process encryptor (the ART test's own shape, and - architecturally -
# a real threat: DarkRadiation, a live bash-script-driven Linux ransomware
# family, per this same investigation) spreads its own file activity
# across many short-lived processes, each landing in its own single-event
# Faust window, so no single window's own features ever cross the model's
# threshold even though the HOST, taken as a whole, is being hit hard.
#
# This does NOT touch the model, its features, or the per-process
# windowing itself (ml_scoring.py's own proven LockBit-detection path,
# confirmed against this project's real Track B data, stays byte-for-byte
# unchanged) - it's a NEW, additive corroboration signal, computed
# Faust-side (ml_pipeline/faust_app/app.py, where windows actually close)
# and fused here via the exact same optional-signal pattern
# network_signal_result/zero_day_result already establish: a dataclass
# result type, an extra fuse() kwarg defaulting to None (strict backward
# compatibility - every existing caller/test is byte-for-byte unchanged),
# and a one-step escalation rule applied only on top of an
# ALREADY-corroborated tier.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BurstCorroborationResult:
    """One host's recent-window burst check, computed Faust-side (see
    ml_pipeline/faust_app/app.py's own _record_and_count_host_burst()) -
    mirrors NetworkSignalResult/ZeroDayResult's own shape deliberately.

    matched         - True iff at least _HOST_BURST_MIN_DISTINCT_ENTITIES
                       (that constant lives Faust-side, not here - this
                       module makes no assumption about the threshold)
                       distinct process_ids on the same host each closed a
                       window with a real file-behavior signal
                       (backend.ml_scoring._has_file_behavior_signal() -
                       reused directly, not a new/second threshold) within
                       a short recent period. False (not None) is the
                       normal "checked, not clustered" result.
    concurrent_count - the real distinct-entity count behind `matched`,
                       for the dashboard note and audit trail. None when
                       matched is False.
    source          - free-text provenance ("faust_host_window_burst" for
                       the real live computation, "fake" for test
                       fixtures) - never used for control flow.
    raw             - reserved for future detail (mirrors
                       NetworkSignalResult/ZeroDayResult's own "detail
                       lives in raw" convention) - currently always None.
    """

    matched: bool
    concurrent_count: Optional[int] = None
    source: str = "unknown"
    raw: Optional[Dict[str, Any]] = None


# ---------------------------------------------------------------------------
# The fusion rule itself
# ---------------------------------------------------------------------------


def fuse(
    ml_detection: Dict[str, Any],
    threat_intel_result: Optional[ThreatIntelResult],
    honey_file_triggered: bool = False,
    network_signal_result: Optional[NetworkSignalResult] = None,
    zero_day_result: Optional[ZeroDayResult] = None,
    honeyfile_evidence: Optional[HoneyFileEvidence] = None,
    burst_corroboration_result: Optional[BurstCorroborationResult] = None,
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

    `zero_day_result` (task 3.3b, optional, default None) adds a FOURTH
    corroboration rule, applied AFTER network's own adjustment above (a
    fixed, disclosed evaluation order - not evaluated independently against
    the original ml+ti base tier - so the combined effect of both extra
    signals is deterministic, not order-ambiguous):

        - Unlike network, a zero-day match CAN promote a `low` base tier on
          its own, straight to `medium` - task-breakdown.md S3.3b's own
          explicit purpose ("for the case where neither [honey-file nor
          RF/XGBoost] fires but behavior still deviates from baseline") is
          BY DEFINITION the case where risk_tier is already `low` here; a
          rule that excluded `low` (matching network's own rule) would make
          this signal permanently inert, never doing anything useful.
        - A zero-day match against an already-escalated (`medium`/`high`)
          tier (whether from ML/threat-intel directly, or already bumped by
          network's own adjustment) escalates exactly one more step,
          capped at `critical` - same corroboration-bonus shape network's
          own rule already uses.
        - This is a real, disclosed, best-effort signal, not a strong
          standalone detector - see `SklearnZeroDaySource`'s own class
          docstring and `planning/zero-day-layer-spec.md` for the real,
          honest evaluation numbers behind this design (separation is much
          weaker in the live-telemetry-shaped feature subspace than in the
          offline-research-dataset-only rich subspace) - the one-step-only
          escalation shape here is deliberately conservative because of
          that, matching S3.3b's own "best-effort, lower priority" framing.

    When `zero_day_result` is None (the default), the tier decision and
    every output field are byte-for-byte identical to this function's
    pre-task-3.3b behavior - same strict backward-compatible extension
    guarantee as network_signal_result's own.

    `honeyfile_evidence` (Final Detection Architecture doc, added
    2026-11-07, optional, default None) adds a FIFTH output key,
    `detection_model` - the doc's own 3-tier (Normal/Suspicious/High Risk)
    + containment-eligibility verdict, computed by `final_detection_model()`
    above. Deliberately does NOT touch `risk_tier`/`arm_signals`/anything
    else this function already returns - see `final_detection_model()`'s
    own docstring and the module-level note above it for the full
    reasoning (this is new, additive, dashboard-facing output; routing
    `select_playbook()` through it instead of today's honey-file bypass is
    an explicit, not-done-here follow-up). When `honeyfile_evidence` is
    None (the default), `detection_model` is omitted entirely - same
    byte-for-byte backward-compatibility guarantee as every other optional
    signal above.

    `burst_corroboration_result` (task "investigate the ML burst-detection gap",
    2026-11-24, optional, default None) adds a SIXTH corroboration rule,
    same one-step-escalation-only-on-an-already-corroborated-tier shape as
    network's own rule (see BurstCorroborationResult's own module-level
    comment for the full gap this closes and why). Evaluated in the fixed
    order network -> zero_day -> burst, each applied to whatever tier the
    previous step left behind, so the combined effect of any subset of the
    three stays deterministic:

        - Never evaluated in isolation, same principle as network's own
          rule and for the same reason: many legitimate processes can
          touch files on a host around the same time (a backup job, a
          package update, several users at once) with nothing malicious
          happening - a bare burst-clustering heuristic alone must not
          auto-escalate a `low` base tier.
        - If burst clustering is detected AND the tier is already `medium`
          or `high` (from ML/threat-intel/network above), that's another
          independent signal agreeing - escalate exactly one step further,
          capped at `critical`.

    When `burst_corroboration_result` is None (the default), the tier
    decision and every output field are byte-for-byte identical to this
    function's pre-this-task behavior - same strict backward-compatible
    extension guarantee as every other optional signal above.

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
    detection_id = ml_detection.get("detection_id") if ml_detection else None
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

    # Task 3.3b's own escalation rule - see fuse()'s own docstring for the
    # full reasoning. Applied AFTER network's own adjustment above (fixed,
    # disclosed evaluation order). Unlike network, zero-day CAN promote a
    # `low` base tier on its own - by definition the only case where this
    # signal has any point at all (S3.3b's own "catches what else misses"
    # purpose).
    zero_day_matched = bool(zero_day_result and zero_day_result.matched)
    if zero_day_matched and risk_tier == "low":
        risk_tier = "medium"
    elif zero_day_matched and risk_tier == "medium":
        risk_tier = "high"
    elif zero_day_matched and risk_tier == "high":
        risk_tier = "critical"
    # risk_tier == "critical": no change - nothing higher to escalate to.

    # This task's own escalation rule - see fuse()'s own docstring for the
    # full reasoning. Applied AFTER network's and zero-day's own
    # adjustments above (fixed, disclosed evaluation order, same
    # convention those two already established). Same shape as network's
    # own rule, deliberately NOT zero-day's: burst clustering alone, like
    # network, is not reliable enough to promote a `low` base tier by
    # itself (see BurstCorroborationResult's own module-level comment on
    # the real false-positive risk - legitimate concurrent host activity).
    burst_matched = bool(burst_corroboration_result and burst_corroboration_result.matched)
    if burst_matched and risk_tier == "medium":
        risk_tier = "high"
    elif burst_matched and risk_tier == "high":
        risk_tier = "critical"
    # risk_tier == "low" or "critical": no change (floor and ceiling of the
    # lattice respectively) - see docstring.

    arm_signals: List[str] = []
    if ml_above_threshold:
        arm_signals.append("ml_anomaly")
    if matched:
        arm_signals.append("threat_intel")
    if burst_matched:
        arm_signals.append("host_burst")
    if network_matched:
        arm_signals.append("network_signal")
    if zero_day_matched:
        arm_signals.append("zero_day_anomaly")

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
    # Task 3.3b - a 5th "Zero-Day" slot, same conditional-append backward-
    # compatibility convention as the Network slot above.
    if zero_day_result is not None:
        dashboard_signals.append(
            {
                "label": "Zero-Day",
                "v": 1.0 if zero_day_matched else 0.0,
                "note": (
                    f"unsupervised anomaly score={zero_day_result.score:.3f}"
                    if zero_day_matched and zero_day_result.score is not None
                    else "no zero-day anomaly observed"
                ),
            }
        )
    # This task - a 6th "Host Burst" slot, same conditional-append
    # backward-compatibility convention as Network/Zero-Day above.
    if burst_corroboration_result is not None:
        dashboard_signals.append(
            {
                "label": "Host Burst",
                "v": 1.0 if burst_matched else 0.0,
                "note": (
                    f"{burst_corroboration_result.concurrent_count} distinct processes on this host "
                    "showed real file activity within the burst window"
                    if burst_matched
                    else "no clustered multi-process file-activity burst observed"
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
    # Built incrementally so omitting network_signal_result/zero_day_result
    # (the default, None) reproduces the exact pre-task-2.7 two-clause
    # string byte-for-byte - same backward-compatibility rule as
    # dashboard_signals above, generalized to a 4th optional clause instead
    # of re-duplicating the whole f-string per combination.
    fusion_phrases = [ml_phrase, ti_phrase]
    if network_signal_result is not None:
        network_phrase = (
            f"network-layer match on {network_indicator}"
            if network_matched
            else "no network-layer anomaly observed"
        )
        fusion_phrases.append(network_phrase)
    if zero_day_result is not None:
        zero_day_phrase = (
            f"unsupervised zero-day anomaly (score={zero_day_result.score:.3f})"
            if zero_day_matched and zero_day_result.score is not None
            else "no zero-day anomaly observed"
        )
        fusion_phrases.append(zero_day_phrase)
    if burst_corroboration_result is not None:
        burst_phrase = (
            f"clustered multi-process file-activity burst ({burst_corroboration_result.concurrent_count} processes)"
            if burst_matched
            else "no multi-process file-activity burst observed"
        )
        fusion_phrases.append(burst_phrase)
    fusion_line = f"{'; '.join(fusion_phrases)} -> risk_tier: {risk_tier}."

    result: Dict[str, Any] = {
        # ARM trigger-payload fields
        "risk_tier": risk_tier,
        "host": host_id,
        "entity": entity,
        "process_id": process_id,
        # Real gap found live (2026-11-15): the dashboard's live event
        # stream (raw ai-rdr-ml-detections-*, one row per scored window)
        # and its alerts list (ARM ActionRecords, one row per trigger
        # actually sent) had no shared field to join a displayed alert's
        # severity back to the specific detection/score that produced it -
        # an operator seeing "critical" on one screen had no way to find
        # the matching score on the other. detection_id is stamped onto
        # every detection at write time (process_batch(), pipeline.py) and
        # flows through unchanged here (ml_detection is the SAME dict
        # object `send_trigger_if_needed()`'s caller later attaches
        # verbatim under this trigger's own "ml_detection" key), so the
        # dashboard can join on it from either direction. None when
        # ml_detection itself is None (e.g. a honey-file-only trigger with
        # no ML detection behind it at all), same convention as
        # host_id/process_id above.
        "detection_id": detection_id,
        "indicator": indicator,
        "arm_signals": arm_signals,
        # dashboard/explainability fields
        "dashboard_signals": dashboard_signals,
        "fusion_line": fusion_line,
    }

    # Final Detection Architecture doc (2026-11-07) - additive only, see
    # fuse()'s own docstring above for the full backward-compatibility
    # contract. Omitted entirely (not present-as-None) when
    # honeyfile_evidence is the default None, matching every other
    # optional-signal convention in this function.
    if honeyfile_evidence is not None:
        verdict = final_detection_model(ml_detection, threat_intel_result, honeyfile_evidence)
        result["detection_model"] = {
            "tier": verdict.tier,
            "containment_eligible": verdict.containment_eligible,
            "correlation_outcome": verdict.correlation.outcome,
            "note": verdict.note,
        }

    return result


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
    # detection_id (real gap found live, 2026-11-15): fuse()'s own
    # "ARM trigger-payload fields" group already includes this (see its
    # own docstring there), but THIS whitelist is what both real
    # TriggerSenders (HttpTriggerSender's actual HTTP POST body and
    # InProcessTriggerSender's direct call) actually send - a field fuse()
    # returns but this function doesn't copy here never reaches ARM at
    # all. Confirmed live: a real GonnaCry trigger's stored ActionRecord
    # had ml_detection.detection_id populated correctly (that part travels
    # as a sub-object, unaffected by this whitelist) but trigger.detection_id
    # itself was None - exactly this gap, not a hypothetical. Same
    # conditional-on-presence convention as process_id/indicator above.
    if fused.get("detection_id") is not None:
        payload["detection_id"] = fused["detection_id"]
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
    """Calls `sender.send()` for `risk_tier` in `ARM_NOTIFIABLE_TIERS`
    ({"medium", "high", "critical"}) OR `"low"` - `fuse()`'s tier lattice
    has no other value, so this covers every possible `risk_tier`.

    Real gap found live (2026-11-15): "low" used to be excluded here
    entirely, so a low-tier fused result never reached ARM at all - not
    even to be told to ignore it, and never created a visible dashboard
    record. That silently violated this project's own design (Table
    6.4.1a's stated Low-tier action is "increase monitoring; log; enrich
    case" - passive, but not nothing) and, worse, meant every single alert
    an operator ever saw was medium-or-above by construction - "medium"
    was the de facto floor, which looked and felt like a safe baseline
    rather than the already-elevated signal it's supposed to be.

    `ARM_NOTIFIABLE_TIERS` itself is deliberately left untouched here
    (rather than just adding "low" to it) because `backend/irdp/
    pipeline.py`'s PathPredict wiring reads that SAME constant for an
    unrelated gate (whether to run PathPredict's own SSH list_directory()
    prediction for this group) - widening it would have silently started
    running PathPredict for every low-tier detection too, a real side
    effect this task never asked for. `handle_trigger()` (arm.py) now
    creates a real, "logged"-status ActionRecord for "low" - still no
    playbook, still never auto-executed - routed through the exact same
    dedup/rate-limiting every other tier already gets, so this can't
    flood the dashboard any worse than medium-tier noise already does
    per entity."""
    if fused["risk_tier"] not in ARM_NOTIFIABLE_TIERS and fused["risk_tier"] != "low":
        return None
    return sender.send(fused)
