"""
Host-liveness tests (the Hosts screen's real backend support). No live
network access - `socket.create_connection` is mocked, matching
test_system_health.py's own established "mock the one real I/O call"
pattern.
"""

from __future__ import annotations

from unittest.mock import patch

from backend.host_health import (
    DEFAULT_HOST_TARGETS,
    LocalHostHealthReader,
    NullHostHealthReader,
    _tcp_reachable,
)
from backend.tests.fakes import FakeHostIsolationChecker


def test_null_reader_reports_unknown_for_every_host():
    results = NullHostHealthReader().get_host_health()
    assert len(results) == len(DEFAULT_HOST_TARGETS)
    assert all(r["status"] == "unknown" for r in results)
    assert all(r["latency_ms"] is None for r in results)


def test_null_reader_never_drops_a_host_from_the_list():
    ids = {r["id"] for r in NullHostHealthReader().get_host_health()}
    assert ids == {t.id for t in DEFAULT_HOST_TARGETS}


def test_tcp_reachable_returns_none_on_connection_refused():
    with patch("socket.create_connection", side_effect=ConnectionRefusedError()):
        assert _tcp_reachable("10.20.0.64", 22, timeout=1.0) is None


def test_tcp_reachable_returns_latency_on_success():
    class _FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    with patch("socket.create_connection", return_value=_FakeSocket()):
        latency = _tcp_reachable("10.20.0.64", 22, timeout=1.0)
    assert latency is not None
    assert latency >= 0.0


def test_airdr_detect_is_always_reachable_by_construction():
    # Self-check - never probes the network for its own host, see
    # module docstring's disclosed limitation (this can't detect
    # airdr-detect/pve-node-1 itself going down).
    with patch("socket.create_connection", side_effect=OSError("should not be called for self")):
        results = LocalHostHealthReader().get_host_health()
    self_row = next(r for r in results if r["id"] == "airdr-detect")
    assert self_row["status"] == "reachable"
    assert self_row["latency_ms"] == 0.0


def test_unreachable_peer_host_is_reported_not_dropped():
    with patch("socket.create_connection", side_effect=OSError("no route to host")):
        results = LocalHostHealthReader().get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["status"] == "unreachable"
    assert target_row["latency_ms"] is None
    # Still present, with its real metadata - never silently removed.
    assert target_row["ip"] == "10.20.0.64"
    assert target_row["role"]


def test_reachable_peer_host_reports_real_latency():
    class _FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    with patch("socket.create_connection", return_value=_FakeSocket()):
        results = LocalHostHealthReader().get_host_health()
    siem_row = next(r for r in results if r["id"] == "airdr-siem")
    assert siem_row["status"] == "reachable"
    assert siem_row["latency_ms"] is not None


def test_get_host_health_covers_every_known_target():
    with patch("socket.create_connection", side_effect=OSError()):
        results = LocalHostHealthReader().get_host_health()
    assert {r["id"] for r in results} == {t.id for t in DEFAULT_HOST_TARGETS}
    assert {r["kind"] for r in results} == {"vm", "proxmox-node"}


# --- isolated-vs-down (host_isolation.py, 2026-11-11) -----------------------


def test_default_isolation_checker_is_a_null_noop():
    # No isolation_checker passed -> NullHostIsolationChecker -> every
    # unreachable probe stays "unreachable", zero behavior change for any
    # deployment that hasn't configured Proxmox credentials (MR !84's
    # original behavior, unmodified).
    with patch("socket.create_connection", side_effect=OSError("no route to host")):
        results = LocalHostHealthReader().get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["status"] == "unreachable"


def test_unreachable_vm_confirmed_isolated_is_reported_isolated_not_down():
    checker = FakeHostIsolationChecker({"airdr-target": True})
    with patch("socket.create_connection", side_effect=OSError("no route to host")):
        results = LocalHostHealthReader(isolation_checker=checker).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["status"] == "isolated"
    assert "airdr-target" in checker.calls


def test_unreachable_vm_not_confirmed_isolated_stays_down():
    # Checker says False (VM running, no lockdown - a real network
    # problem) - must NOT be upgraded to "isolated".
    checker = FakeHostIsolationChecker({"airdr-target": False})
    with patch("socket.create_connection", side_effect=OSError("no route to host")):
        results = LocalHostHealthReader(isolation_checker=checker).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["status"] == "unreachable"


def test_unreachable_vm_unverifiable_isolation_stays_down():
    # Checker says None (can't verify - unmapped host, VM not running,
    # Proxmox unreachable) - falls back to plain "unreachable", never
    # fabricated as isolated.
    checker = FakeHostIsolationChecker({"airdr-target": None})
    with patch("socket.create_connection", side_effect=OSError("no route to host")):
        results = LocalHostHealthReader(isolation_checker=checker).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["status"] == "unreachable"


def test_isolation_checker_never_consulted_for_proxmox_node_targets():
    # Isolation is a VM-guest concept (Track B locks down a VM, not a
    # hypervisor node) - a down Proxmox node must never be relabeled.
    checker = FakeHostIsolationChecker({"pve-node-2": True, "pve-node-1": True})
    with patch("socket.create_connection", side_effect=OSError("no route to host")):
        results = LocalHostHealthReader(isolation_checker=checker).get_host_health()
    night920_row = next(r for r in results if r["id"] == "pve-node-2")
    assert night920_row["status"] == "unreachable"
    assert "pve-node-2" not in checker.calls


def test_isolation_checker_never_consulted_when_probe_already_succeeds():
    class _FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    checker = FakeHostIsolationChecker({"airdr-siem": True})
    with patch("socket.create_connection", return_value=_FakeSocket()):
        results = LocalHostHealthReader(isolation_checker=checker).get_host_health()
    siem_row = next(r for r in results if r["id"] == "airdr-siem")
    assert siem_row["status"] == "reachable"
    assert checker.calls == []
