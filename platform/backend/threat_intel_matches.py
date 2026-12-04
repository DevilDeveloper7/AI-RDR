"""Threat-intel matches on real alerts, for the dashboard's Threat
Intelligence page (2026-12-04).

The page used to list only the old VirusTotal/OpenSearch lookup cache, which
the live pipeline no longer writes to. The matches that matter live on the
ARM alerts themselves: every alert whose trigger carries the `threat_intel`
signal. Each row has the alert id, detection id, the matched indicator, where
the verdict came from, and links to the public abuse.ch pages for it.

Alerts created after this change also carry `trigger.threat_intel` (provider
answers from M4, see risk_fusion.threat_intel_summary()). Older alerts only
have `trigger.indicator`, so their provider details are reported as not
recorded, never guessed.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_HASH_KINDS = {32: "md5", 40: "sha1", 64: "sha256"}
_CONTAINMENT_PLAYBOOKS = frozenset({"PB-FAST-FREEZE", "PB-FAST-CONTAIN"})
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def indicator_type(value: Optional[str], declared: Optional[str] = None) -> Optional[str]:
    if declared:
        return declared
    if not value:
        return None
    if _HEX.match(value) and len(value) in _HASH_KINDS:
        return "hash"
    if _IPV4.match(value) or ":" in value:
        return "ip"
    return "domain"


def abusech_links(value: Optional[str], ioc_type: Optional[str]) -> List[Dict[str, str]]:
    """Public abuse.ch pages for an indicator (no API key needed to open)."""
    if not value or not ioc_type:
        return []
    v = value.strip()
    links: List[Dict[str, str]] = []
    if ioc_type == "hash":
        kind = _HASH_KINDS.get(len(v))
        if kind == "sha256":
            links.append({"label": "MalwareBazaar sample", "url": f"https://bazaar.abuse.ch/sample/{v.lower()}/"})
        elif kind:
            links.append({
                "label": "MalwareBazaar search",
                "url": f"https://bazaar.abuse.ch/browse.php?search={quote(f'{kind}:{v.lower()}')}",
            })
        links.append({"label": "ThreatFox search", "url": f"https://threatfox.abuse.ch/browse.php?search={quote(f'ioc:{v.lower()}')}"})
    else:
        links.append({"label": "ThreatFox search", "url": f"https://threatfox.abuse.ch/browse.php?search={quote(f'ioc:{v}')}"})
        links.append({"label": "URLhaus search", "url": f"https://urlhaus.abuse.ch/browse.php?search={quote(v)}"})
    return links


def _is_mock(ti: Dict[str, Any]) -> bool:
    names = [str(p.get("provider") or "") for p in ti.get("providers") or []]
    names += [str(s) for s in ti.get("sources") or []]
    return any(n.startswith("mock") for n in names) or "MOCK-DATA" in (ti.get("tags") or [])


def threat_intel_matches(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for r in records:
        # Containment records (fast freeze / fast contain) copy the alert's
        # trigger; listing them too would show every match twice.
        if r.get("playbook_id") in _CONTAINMENT_PLAYBOOKS:
            continue
        trigger = r.get("trigger") or {}
        if "threat_intel" not in (trigger.get("signals") or []):
            continue
        ti = trigger.get("threat_intel") if isinstance(trigger.get("threat_intel"), dict) else None
        indicator = (ti or {}).get("indicator") or trigger.get("indicator")
        itype = indicator_type(indicator, (ti or {}).get("indicator_type"))
        ml = trigger.get("ml_detection") or {}
        rows.append(
            {
                "alert_id": r.get("action_id"),
                "playbook_id": r.get("playbook_id"),
                "playbook_name": r.get("playbook_name"),
                "status": r.get("status"),
                "created_at": r.get("created_at"),
                "host": r.get("host"),
                "process_id": trigger.get("process_id"),
                "process_name": ml.get("process_name") or trigger.get("process_name"),
                "risk_tier": trigger.get("risk_tier"),
                "signals": trigger.get("signals") or [],
                "detection_id": trigger.get("detection_id") or ml.get("detection_id"),
                "indicator": indicator,
                "indicator_type": itype,
                "source": (ti or {}).get("source") or trigger.get("source"),
                "details_recorded": ti is not None,
                "mock": _is_mock(ti) if ti else None,
                "verdict": (ti or {}).get("verdict"),
                "score": (ti or {}).get("score"),
                "sources": (ti or {}).get("sources") or [],
                "tags": (ti or {}).get("tags") or [],
                "enriched_at": (ti or {}).get("enriched_at"),
                "providers": (ti or {}).get("providers") or [],
                "links": abusech_links(indicator, itype),
            }
        )
    rows.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return rows
