"""
Host/infrastructure liveness monitoring - real backend support for the
dashboard's new Hosts screen, built in direct response to a confirmed real
gap: nothing anywhere in this codebase checks whether the `airdr-*` hosts
themselves, or the two Proxmox nodes carrying them, are actually up.
`system_health.py` (task B1.4) only checks services running ON
`airdr-detect` and the OpenSearch *cluster's* own health - it never asks
"is `airdr-target` reachable at all." Before this module, a downed peer VM
or Proxmox node produced zero alarm anywhere on the dashboard - nothing was
ever asking.

Deliberately scoped to what's answerable WITHOUT a new credential, same
discipline `system_health.py`'s own module docstring already follows:
  - `airdr-target`: a plain TCP-connect probe on port 22 - the same
    `arm-executor` SSH control channel ARM's `SSHHostController` already
    depends on, so "this check passes" means "ARM's own real channel is
    open," not an arbitrary unrelated port.
  - `airdr-siem`: a TCP-connect probe on port 9200 (OpenSearch) -
    deliberately a plain socket test, not `system_health.py`'s own
    `_cluster/health` question (that one asks the cluster "are you
    healthy," this one only asks "is anything listening at all" -
    distinct, complementary signal, not a duplicate).
  - `airdr-detect` (self): trivially "reachable" - this process answered
    the request. See the disclosed limitation below for what this does
    NOT mean.
  - The two physical Proxmox nodes (`pve-node-2`, `pve-node-1`): a
    TCP-connect probe on 8006 (the Proxmox web/API port). Reachability
    only, NOT a hypervisor-level health read - no Proxmox API credential
    is wired into this process anywhere live (`ProxmoxHostController`
    exists in `host_controller.py` but is explicitly demo/test scope per
    its own docstring, and `create_app()` never constructs it with real
    credentials - the live isolate/snapshot path is `SSHHostController`,
    confirmed by grepping `app.py`). A real hypervisor-level read (VM
    power state, node CPU/mem) would need its own separately-provisioned
    credential - not built here, disclosed as a real open gap instead of
    quietly pretending a TCP probe is equivalent.

**Known, disclosed, and NOT solved by this module**: `airdr-detect`
checking its own reachability is trivially true by construction - if this
process can answer the request, it's up. If `airdr-detect` itself (or the
`pve-node-1` node hosting it) goes down, this dashboard goes down with it
and reports nothing - no in-app alarm is possible for that one case, from
inside the very thing that went down. That needs an external watcher
(outside this process entirely - e.g. a Semaphore-scheduled check hitting
`/health` from elsewhere, or infra-level alerting), not a dashboard panel.
Stated plainly here rather than silently implying this screen covers every
failure mode.

**Isolated vs. down (added 2026-11-11, real gap found live)**: a plain TCP
probe cannot tell "deliberately firewalled ahead of a live ransomware
detonation run" (Track B) apart from "actually crashed" - both look like a
dropped connection. When a probe fails, this reader now asks
`host_isolation.py`'s `HostIsolationChecker` (Proxmox VM power state +
VM-level firewall policy - the only honest signal, not a network guess) and
reports `status="isolated"` instead of `"unreachable"` only when that
checker positively confirms it. Unconfigured (the default - no Proxmox API
credential set), unmapped, or unreachable Proxmox: falls back to exactly
today's `"unreachable"` behavior, zero regression.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .host_isolation import HostIsolationChecker, NullHostIsolationChecker

log = logging.getLogger(__name__)


def _find_active_arm_isolation(actions: List[Dict[str, Any]], host_id: str) -> Optional[str]:
    """Real gap found live, 2026-11-16: ARM's own `isolate_host` action
    (backend/host_controller.py's "quarantine bridge" - deliberately keeps
    the SSH control channel open, only drops everything else) never makes
    this reader's own TCP:22 probe fail, so an ARM-isolated host has
    reported plain `"reachable"` on this screen, with ZERO indication
    anywhere that ARM has it locked down - a completely different signal
    from the Proxmox-policy-based `"isolated"` status above (which only
    ever fires when the TCP probe DOES fail).

    Returns the `action_id` of the most recent action against this host
    that is still ACTUALLY in effect: `status == "executed"` (not yet
    `undone`/re-approved away) AND its `results` contain a successful
    `isolate_host` step. Mirrors `arm.py`'s own `undo()` gating exactly
    (`record["status"] != "executed"` is its own rejection condition) -
    so a release click built on this id is guaranteed to succeed, never a
    stale/already-undone reference. Deliberately does NOT attempt to
    detect the Track B hypervisor-firewall lockdown (`host_isolation.py`'s
    own, separate mechanism) - a disclosed, deliberate scope boundary:
    that lockdown has no ARM action_id to release via `undo()` at all, and
    stays a manual/Ansible-driven release, not a dashboard button (real
    blast-radius decision, not an oversight)."""
    candidates = [
        a
        for a in actions
        if a.get("host") == host_id
        and a.get("status") == "executed"
        and any(
            r.get("action") == "isolate_host" and r.get("status") == "success"
            for r in (a.get("results") or [])
        )
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda a: a.get("created_at", ""))["action_id"]


@dataclass(frozen=True)
class HostTarget:
    id: str
    label: str
    kind: str  # "vm" | "proxmox-node"
    ip: str
    port: int
    role: str
    checked_via: str


# Real inventory, updated 2026-12-04 to the post-redesign lab (all AI-RDR
# VMs run on Proxmox node pve-node-1; pve-node-2 no longer hosts any of them).
# Ports are ones airdr-detect is allowed to reach: SSH on target (ARM's own
# executor channel), OpenSearch on siem, M4 on airdr-ml (its UFW allows
# 5004 from airdr-detect only), SSH on airdr-kafka (its 9092 is firewalled
# to airdr-target and airdr-ml only).
DEFAULT_HOST_TARGETS: List[HostTarget] = [
    HostTarget(
        id="airdr-target",
        label="airdr-target",
        kind="vm",
        ip="10.20.0.64",
        port=22,
        role="Monitored host: Falco (eBPF) + forwarder, fast local watcher (cgroup quarantine + BPF), honeyfiles, Zeek",
        checked_via="TCP:22 (arm-executor SSH channel)",
    ),
    HostTarget(
        id="airdr-kafka",
        label="airdr-kafka",
        kind="vm",
        ip="10.20.0.67",
        port=22,
        role="Kafka broker (KRaft): falco-events, detections",
        # 9092 is firewalled to airdr-target/airdr-ml only (by design), so
        # probing it from here always failed for a healthy broker.
        checked_via="TCP:22 (SSH; broker port 9092 admits only airdr-target and airdr-ml)",
    ),
    HostTarget(
        id="airdr-ml",
        label="airdr-ml",
        kind="vm",
        ip="10.20.0.66",
        port=5004,
        role="Faust stream windows + ML v5 scoring, M4 threat intel (abuse.ch / OTX)",
        checked_via="TCP:5004 (M4, allowed from airdr-detect only)",
    ),
    HostTarget(
        id="airdr-detect",
        label="airdr-detect (this host)",
        kind="vm",
        ip="10.20.0.63",
        port=0,
        role="ARM + risk fusion API, fast-freeze cases, this dashboard",
        checked_via="self - answered this request",
    ),
    HostTarget(
        id="airdr-siem",
        label="airdr-siem",
        kind="vm",
        ip="10.20.0.62",
        port=9200,
        role="OpenSearch store (Wazuh indexer): ARM actions, ML detections, audit. Wazuh manager/dashboard stopped",
        checked_via="TCP:9200 (OpenSearch)",
    ),
    HostTarget(
        id="pve-node-1",
        label="pve-node-1 (Proxmox node)",
        kind="proxmox-node",
        ip="10.20.0.4",
        port=8006,
        role="hosts every airdr-* VM",
        checked_via="TCP:8006 (Proxmox web/API port, reachability only)",
    ),
]


def host_targets_from_env(var: str = "AIRDR_HOST_TARGETS") -> Optional[List[HostTarget]]:
    """Host inventory from a JSON list in the environment, or None.

    Lets a deployment other than the VM lab (the Docker Compose lab) probe
    its own hosts instead of DEFAULT_HOST_TARGETS. Each item needs id, ip
    and port; label, kind ("vm" or "proxmox-node"), role and checked_via
    are optional. An unset or empty variable keeps the default inventory;
    malformed JSON is an error, so a typo can't silently hide every host.
    """
    raw = os.environ.get(var, "").strip()
    if not raw:
        return None
    items = json.loads(raw)
    if not isinstance(items, list) or not items:
        raise ValueError(f"{var} must be a non-empty JSON list")
    targets = []
    for item in items:
        port = int(item["port"])
        targets.append(HostTarget(
            id=str(item["id"]),
            label=str(item.get("label", item["id"])),
            kind=str(item.get("kind", "vm")),
            ip=str(item["ip"]),
            port=port,
            role=str(item.get("role", "")),
            checked_via=str(item.get("checked_via", f"TCP:{port}")),
        ))
    return targets


class HostHealthReader(ABC):
    """Abstract host-liveness check. One ABC, one real implementation, one
    null - mirroring every other real-client ABC in this codebase
    (SystemHealthReader, StorageHealthReader, ThreatIntelClient, etc.)."""

    @abstractmethod
    def get_host_health(self) -> List[Dict[str, Any]]:
        """One dict per known host: id/label/kind/ip/role/status/
        checked_via/latency_ms/arm_isolation_action_id. Must never raise -
        an unreachable host degrades to status="unreachable", never
        silently dropped from the list (a missing row would read as
        "nothing to report" instead of the real "this host is down")."""


class NullHostHealthReader(HostHealthReader):
    """Real no-op - every host reported "unknown", never fabricated as
    reachable. The live default only if LocalHostHealthReader itself can't
    be constructed, which in practice never happens - unlike every other
    *_reader in this codebase, this one needs no credential at all."""

    def __init__(self, targets: Optional[List[HostTarget]] = None) -> None:
        self.targets = targets if targets is not None else DEFAULT_HOST_TARGETS

    def get_host_health(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": t.id,
                "label": t.label,
                "kind": t.kind,
                "ip": t.ip,
                "role": t.role,
                "status": "unknown",
                "checked_via": t.checked_via,
                "latency_ms": None,
                "arm_isolation_action_id": None,
            }
            for t in self.targets
        ]


def _tcp_reachable(ip: str, port: int, timeout: float) -> Optional[float]:
    """Returns round-trip latency in ms, or None if unreachable. Never
    raises - any socket error (refused, timed out, no route, DNS failure)
    degrades to None, same never-raise discipline every other real check
    in this codebase follows (see system_health.py's _opensearch_status)."""
    start = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return (time.monotonic() - start) * 1000.0
    except OSError:
        return None


class LocalHostHealthReader(HostHealthReader):
    """Real implementation - a TCP-connect probe per target, see module
    docstring for exactly what port/channel each host is checked on and
    why."""

    def __init__(
        self,
        targets: Optional[List[HostTarget]] = None,
        timeout: float = 2.0,
        isolation_checker: Optional[HostIsolationChecker] = None,
        action_lister: Optional[Callable[[], List[Dict[str, Any]]]] = None,
    ) -> None:
        self.targets = targets if targets is not None else DEFAULT_HOST_TARGETS
        self.timeout = timeout
        self.isolation_checker = isolation_checker or NullHostIsolationChecker()
        # ARM-isolation detection (see _find_active_arm_isolation's own
        # docstring) - optional, same all-or-nothing convention every other
        # real dependency in this codebase uses: omitted (every caller
        # before this task), arm_isolation_action_id is always None, zero
        # behavior change. Callable, not a stored list, so each
        # get_host_health() call sees the CURRENT action set, not whatever
        # was live when this reader was constructed (this reader is
        # long-lived, constructed once at app startup - see app.py).
        self.action_lister = action_lister

    def get_host_health(self) -> List[Dict[str, Any]]:
        # Fetched once per call, not once per host - avoids an N-host-times
        # redundant fetch of the same action list. Never raises: any
        # failure from the lister (OpenSearch down, etc.) degrades to "no
        # ARM-isolation opinion for anyone this call", not a broken Hosts
        # screen - matches this whole module's own never-raise discipline.
        actions: List[Dict[str, Any]] = []
        if self.action_lister is not None:
            try:
                actions = self.action_lister()
            except Exception:  # noqa: BLE001
                actions = []

        results: List[Dict[str, Any]] = []
        for t in self.targets:
            if t.id == "airdr-detect":
                # Trivially true by construction - see module docstring's
                # disclosed limitation for what this does NOT mean.
                status, latency = "reachable", 0.0
            else:
                latency = _tcp_reachable(t.ip, t.port, self.timeout)
                status = "reachable" if latency is not None else "unreachable"
                if status == "unreachable" and t.kind == "vm":
                    # Only VM guests can be "isolated" in the Track B sense -
                    # a Proxmox node itself (kind="proxmox-node") going dark
                    # is never a deliberate-lockdown story, so no isolation
                    # opinion is sought for those. See host_isolation.py's
                    # own module docstring for the decision rule - this only
                    # ever upgrades the status when BOTH facts (VM running,
                    # firewall default-deny active) are positively confirmed.
                    if self.isolation_checker.is_isolated(t.id) is True:
                        status = "isolated"
                if status == "unreachable":
                    log.warning(
                        "Host health check: %s (%s:%s) unreachable",
                        t.id,
                        t.ip,
                        t.port,
                    )
            # Independent of the status computed above, by design - an
            # ARM-isolated host keeps answering this TCP probe fine (see
            # _find_active_arm_isolation's own docstring), so this check
            # always runs for every VM regardless of whether `status` is
            # "reachable", "unreachable", or "isolated".
            arm_isolation_action_id = (
                _find_active_arm_isolation(actions, t.id) if t.kind == "vm" else None
            )
            results.append(
                {
                    "id": t.id,
                    "label": t.label,
                    "kind": t.kind,
                    "ip": t.ip,
                    "role": t.role,
                    "status": status,
                    "checked_via": t.checked_via,
                    "latency_ms": round(latency, 1) if latency is not None else None,
                    "arm_isolation_action_id": arm_isolation_action_id,
                }
            )
        return results
