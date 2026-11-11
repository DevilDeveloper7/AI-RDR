"""
Proxmox-backed isolation detection - distinguishes a deliberately isolated
host (Track B's pre-detonation lockdown, or a future ARM-driven containment)
from a genuinely down one. Real gap found 2026-11-11: `host_health.py`'s
TCP-connect probe (task "host-health-monitoring", MR !84) cannot tell these
apart - a dropped SYN looks identical whether the peer is firewalled or
actually crashed - so `airdr-target` being deliberately locked down ahead of
a live ransomware detonation run would misreport on the Hosts dashboard as a
down-host alarm.

**The only honest signal is the hypervisor itself, not a network guess**:
confirmed directly against the real cluster (pve-cluster, 4 Proxmox nodes)
that `airdr-target`'s current real state is VM running + a Proxmox VM-level
firewall with `policy_in`/`policy_out` both DROP and a narrow ACCEPT
allowlist (SSH from two control-plane IPs, Wazuh/OpenSearch egress to
airdr-siem only) - i.e. a real, active, deliberate lockdown, not an outage.
That combination (VM running AND firewall default-deny active) is this
module's whole decision rule - see `is_isolated()`'s own docstring.

**Node assignment is NOT stable - never hardcode it.** `airdr-target` was
VMID 125 on node `pve-node-2` as late as 2026-10-29 (confirmed from this
project's own Semaphore task history) and is on node `pve-node-1` today - a
live migration moved it between those two dates with nothing anywhere
tracking that. This module always re-resolves VMID -> current node from
`/cluster/resources?type=vm` on every check, never caches or assumes it.

Mirrors `m2_client.py`'s exact seam shape (own module, not folded into
`host_health.py` - same reasoning that module's own docstring gives: this is
a live network dependency needing a real fake/real split, not a static local
read like `ml_scoring.py`'s file-backed score): one ABC, one real
implementation safe to construct with no live infra (building
`HostIsolationChecker` opens no connection - only `is_isolated()` needs a
reachable Proxmox API), one fake in `tests/fakes.py` (`FakeHostIsolationChecker`,
matching `FakeM2Client`'s own convention).

**Never-raise contract (load-bearing, matching every other seam in this
codebase - see `m2_client.py`'s `M2Client` docstring for the same wording)**:
`is_isolated()` must never raise for an ordinary failure - connection error,
timeout, non-2xx response, an unmapped host, a VM that isn't running, or a
malformed response body. All of those return `None` or `False` (never an
exception) - callers must treat anything other than `True` as "no isolation
opinion," falling back to `host_health.py`'s pre-existing plain
"unreachable" status. `is_isolated()` only ever returns `True` when BOTH the
VM-running and firewall-lockdown facts are positively confirmed - it never
infers isolation from the mere absence of information.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)


class HostIsolationChecker(ABC):
    """Abstract Proxmox-backed isolation check. See module docstring for the
    exact decision rule and the never-raise contract."""

    @abstractmethod
    def is_isolated(self, host_id: str) -> Optional[bool]:
        """True = confirmed deliberately isolated (VM running + an active
        Proxmox default-deny VM firewall). False = confirmed NOT isolated
        (VM running, no lockdown active - i.e. a real reachability problem,
        not a policy). None = can't verify (no VMID mapping for this host,
        Proxmox unreachable, or the VM isn't running - that last case is
        `host_health.py`'s own "down" story to tell, not this module's, so
        it's deliberately `None` here, not `False`) - never raises."""


class NullHostIsolationChecker(HostIsolationChecker):
    """Real no-op - every host "can't verify," never fabricated as isolated.
    The live default whenever Proxmox API credentials aren't configured -
    zero behavior change for any deployment that hasn't set them:
    `host_health.py` falls back to its pre-existing plain "unreachable"
    status exactly as it did before this module existed."""

    def is_isolated(self, host_id: str) -> Optional[bool]:
        return None


class RealHostIsolationChecker(HostIsolationChecker):
    """Real implementation - calls the Proxmox VE API (via `proxmoxer`,
    lazily imported, mirroring `host_controller.py`'s `ProxmoxHostController`
    own convention) to check VM power state and VM-level firewall policy for
    a mapped host. Constructing this class opens no connection (same
    convention as every other `Real*` class in this codebase) - only
    `is_isolated()` needs a reachable Proxmox API.

    `vmid_map` is required and explicit (same spirit as
    `ProxmoxHostController.vmid_map` - never guessed or hardcoded): a host
    with no entry always returns `None`, by design, same as an unconfigured
    checker."""

    def __init__(
        self,
        api_host: str,
        user: str,
        token_name: str,
        token_value: str,
        vmid_map: Optional[Dict[str, int]] = None,
        verify_ssl: bool = False,
        timeout: float = 3.0,
    ) -> None:
        from proxmoxer import ProxmoxAPI  # lazy import - see host_controller.py's own convention

        self._proxmox = ProxmoxAPI(
            api_host,
            user=user,
            token_name=token_name,
            token_value=token_value,
            verify_ssl=verify_ssl,
            timeout=timeout,
        )
        self.vmid_map = vmid_map or {}

    def _resolve_node(self, vmid: int) -> Optional[str]:
        """VMID -> its CURRENT node, from the cluster-wide resource list -
        never cached, never assumed. See module docstring: this VM has
        already migrated between nodes once with nothing tracking it, so a
        remembered node would silently go stale the same way the project's
        own Ansible inventory already did."""
        try:
            resources: List[Dict[str, Any]] = self._proxmox.cluster.resources.get(type="vm")
        except Exception:  # noqa: BLE001 - any proxmoxer/requests failure, never raise
            return None
        for resource in resources or []:
            if resource.get("vmid") == vmid:
                return resource.get("node")
        return None

    def is_isolated(self, host_id: str) -> Optional[bool]:
        vmid = self.vmid_map.get(host_id)
        if vmid is None:
            return None

        node = self._resolve_node(vmid)
        if not node:
            return None

        try:
            status = self._proxmox.nodes(node).qemu(vmid).status.current.get()
        except Exception:  # noqa: BLE001
            return None
        if status.get("status") != "running":
            # Genuinely not running - that's host_health.py's "down" story
            # to tell, not an isolation opinion. Deliberately None, not
            # False: this module only ever asserts a *positive* fact.
            return None

        try:
            options = self._proxmox.nodes(node).qemu(vmid).firewall.options.get()
        except Exception:  # noqa: BLE001
            return None

        locked_down = (
            str(options.get("enable")) == "1"
            and str(options.get("policy_in", "")).upper() == "DROP"
            and str(options.get("policy_out", "")).upper() == "DROP"
        )
        if not locked_down:
            return False

        log.info(
            "Host isolation check: %s (VMID %s on %s) confirmed deliberately isolated",
            host_id,
            vmid,
            node,
        )
        return True
