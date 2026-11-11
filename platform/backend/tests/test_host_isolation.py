"""
HostIsolationChecker tests (task host-isolation-detection). No live
Proxmox API, no live network - `proxmoxer.ProxmoxAPI` is mocked, matching
test_m2_client.py's own established pattern for a lazily-imported real
client (`unittest.mock.patch` on the module attribute the real class
imports at call time).

Covers:
  - never-raise behavior: a `cluster.resources.get()`/`status.current.get()`/
    `firewall.options.get()` failure (connection error, timeout, anything)
    all return `None`, never propagate.
  - the decision rule from host_isolation.py's own module docstring: `True`
    only when VM running AND firewall enable=1/policy_in=DROP/policy_out=DROP
    are ALL positively confirmed; `False` when the VM is running but not
    locked down; `None` when the VM isn't running, is unmapped, or Proxmox
    is unreachable.
  - VMID -> node is re-resolved from `/cluster/resources` every call, never
    cached - the real scenario this project hit (`airdr-target` migrated
    from node `pve-node-2` to `pve-node-1` with nothing tracking it).
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from backend.host_isolation import (
    NullHostIsolationChecker,
    RealHostIsolationChecker,
)


def _fake_proxmox(resources, status=None, firewall_options=None, raise_on=None):
    """Builds a MagicMock standing in for `proxmoxer.ProxmoxAPI(...)`,
    wired so `.cluster.resources.get(type="vm")`,
    `.nodes(node).qemu(vmid).status.current.get()`, and
    `.nodes(node).qemu(vmid).firewall.options.get()` return the given
    canned values - or raise, if `raise_on` names that call."""
    raise_on = raise_on or set()
    proxmox = MagicMock()

    if "resources" in raise_on:
        proxmox.cluster.resources.get.side_effect = RuntimeError("boom")
    else:
        proxmox.cluster.resources.get.return_value = resources

    qemu_mock = proxmox.nodes.return_value.qemu.return_value
    if "status" in raise_on:
        qemu_mock.status.current.get.side_effect = RuntimeError("boom")
    else:
        qemu_mock.status.current.get.return_value = status or {}

    if "firewall" in raise_on:
        qemu_mock.firewall.options.get.side_effect = RuntimeError("boom")
    else:
        qemu_mock.firewall.options.get.return_value = firewall_options or {}

    return proxmox


def _make_checker(proxmox, vmid_map=None):
    if vmid_map is None:
        vmid_map = {"airdr-target": 125}
    with patch("proxmoxer.ProxmoxAPI", return_value=proxmox):
        return RealHostIsolationChecker(
            api_host="pve.example",
            user="root@pam",
            token_name="tok",
            token_value="secret",
            vmid_map=vmid_map,
        )


def test_null_checker_always_returns_none():
    assert NullHostIsolationChecker().is_isolated("airdr-target") is None


def test_unmapped_host_returns_none_without_any_api_call():
    proxmox = _fake_proxmox(resources=[])
    checker = _make_checker(proxmox, vmid_map={})
    assert checker.is_isolated("airdr-target") is None
    proxmox.cluster.resources.get.assert_not_called()


def test_confirmed_running_and_locked_down_returns_true():
    proxmox = _fake_proxmox(
        resources=[{"vmid": 125, "node": "pve-node-1", "type": "qemu"}],
        status={"status": "running"},
        firewall_options={"enable": 1, "policy_in": "DROP", "policy_out": "DROP"},
    )
    checker = _make_checker(proxmox)
    assert checker.is_isolated("airdr-target") is True
    # Re-resolves the node every call rather than hardcoding/caching it -
    # the real scenario this project hit.
    proxmox.nodes.assert_any_call("pve-node-1")


def test_running_but_not_locked_down_returns_false():
    proxmox = _fake_proxmox(
        resources=[{"vmid": 125, "node": "pve-node-1", "type": "qemu"}],
        status={"status": "running"},
        firewall_options={"enable": 0, "policy_in": "ACCEPT", "policy_out": "ACCEPT"},
    )
    checker = _make_checker(proxmox)
    assert checker.is_isolated("airdr-target") is False


def test_vm_not_running_returns_none_not_false():
    # Not-running is host_health.py's own "down" story, not an isolation
    # opinion - deliberately None, never False (never fabricated).
    proxmox = _fake_proxmox(
        resources=[{"vmid": 125, "node": "pve-node-1", "type": "qemu"}],
        status={"status": "stopped"},
    )
    checker = _make_checker(proxmox)
    assert checker.is_isolated("airdr-target") is None


def test_vmid_not_found_in_cluster_resources_returns_none():
    proxmox = _fake_proxmox(resources=[{"vmid": 999, "node": "pve-node-1", "type": "qemu"}])
    checker = _make_checker(proxmox)
    assert checker.is_isolated("airdr-target") is None


def test_cluster_resources_failure_returns_none_not_raise():
    proxmox = _fake_proxmox(resources=None, raise_on={"resources"})
    checker = _make_checker(proxmox)
    assert checker.is_isolated("airdr-target") is None


def test_status_lookup_failure_returns_none_not_raise():
    proxmox = _fake_proxmox(
        resources=[{"vmid": 125, "node": "pve-node-1", "type": "qemu"}],
        raise_on={"status"},
    )
    checker = _make_checker(proxmox)
    assert checker.is_isolated("airdr-target") is None


def test_firewall_lookup_failure_returns_none_not_raise():
    proxmox = _fake_proxmox(
        resources=[{"vmid": 125, "node": "pve-node-1", "type": "qemu"}],
        status={"status": "running"},
        raise_on={"firewall"},
    )
    checker = _make_checker(proxmox)
    assert checker.is_isolated("airdr-target") is None


def test_node_reresolved_after_a_live_migration():
    # First call: VM is on pve-node-2. Second call: migrated to pve-node-1.
    # Nothing cached from the first call may leak into the second.
    proxmox = _fake_proxmox(
        resources=[{"vmid": 125, "node": "pve-node-2", "type": "qemu"}],
        status={"status": "running"},
        firewall_options={"enable": 1, "policy_in": "DROP", "policy_out": "DROP"},
    )
    checker = _make_checker(proxmox)
    assert checker.is_isolated("airdr-target") is True
    proxmox.nodes.assert_any_call("pve-node-2")

    proxmox.cluster.resources.get.return_value = [
        {"vmid": 125, "node": "pve-node-1", "type": "qemu"}
    ]
    assert checker.is_isolated("airdr-target") is True
    proxmox.nodes.assert_any_call("pve-node-1")
