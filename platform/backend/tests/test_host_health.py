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
    checker = FakeHostIsolationChecker({"pve-node-1": True})
    with patch("socket.create_connection", side_effect=OSError("no route to host")):
        results = LocalHostHealthReader(isolation_checker=checker).get_host_health()
    node_row = next(r for r in results if r["id"] == "pve-node-1")
    assert node_row["status"] == "unreachable"
    assert "pve-node-1" not in checker.calls


def test_inventory_matches_the_post_redesign_lab():
    # 2026-12-04: Kafka and ML hosts are part of the live path; no role still
    # claims a Wazuh agent/manager, and pve-node-2 hosts no AI-RDR VM any more.
    ids = {t.id for t in DEFAULT_HOST_TARGETS}
    assert {"airdr-target", "airdr-kafka", "airdr-ml", "airdr-detect", "airdr-siem", "pve-node-1"} == ids
    assert not any("Wazuh agent" in t.role or "Wazuh Manager" in t.role for t in DEFAULT_HOST_TARGETS)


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


# --- ARM-isolation detection (2026-11-16) -----------------------------------
# Deliberately a completely separate dependency/code path from the Proxmox
# isolation_checker tests above - no Proxmox awareness at all, see
# _find_active_arm_isolation's own docstring for why ARM's own isolate_host
# never makes the TCP probe above fail in the first place.


def _socket_always_connects():
    class _FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    return patch("socket.create_connection", return_value=_FakeSocket())


def test_arm_isolation_action_id_is_none_without_an_action_lister():
    # No action_lister passed (every caller before this task) -> zero
    # behavior change.
    with _socket_always_connects():
        results = LocalHostHealthReader().get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["arm_isolation_action_id"] is None


def test_arm_isolation_action_id_set_for_an_active_executed_isolate_host():
    actions = [
        {
            "action_id": "abc123",
            "host": "airdr-target",
            "status": "executed",
            "created_at": "2026-11-16T10:00:00+00:00",
            "results": [{"action": "isolate_host", "status": "success"}],
        }
    ]
    with _socket_always_connects():
        results = LocalHostHealthReader(action_lister=lambda: actions).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    # Reachable (ARM's own isolate_host keeps SSH open) AND flagged - the
    # whole point of this field being independent of `status`.
    assert target_row["status"] == "reachable"
    assert target_row["arm_isolation_action_id"] == "abc123"


def test_arm_isolation_action_id_none_once_undone():
    actions = [
        {
            "action_id": "abc123",
            "host": "airdr-target",
            "status": "undone",
            "created_at": "2026-11-16T10:00:00+00:00",
            "results": [{"action": "isolate_host", "status": "success"}],
        }
    ]
    with _socket_always_connects():
        results = LocalHostHealthReader(action_lister=lambda: actions).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["arm_isolation_action_id"] is None


def test_arm_isolation_action_id_none_when_isolate_host_step_itself_failed():
    actions = [
        {
            "action_id": "abc123",
            "host": "airdr-target",
            "status": "executed",
            "created_at": "2026-11-16T10:00:00+00:00",
            "results": [{"action": "isolate_host", "status": "failed"}],
        }
    ]
    with _socket_always_connects():
        results = LocalHostHealthReader(action_lister=lambda: actions).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["arm_isolation_action_id"] is None


def test_arm_isolation_action_id_picks_the_most_recent_candidate():
    actions = [
        {
            "action_id": "older",
            "host": "airdr-target",
            "status": "executed",
            "created_at": "2026-11-16T09:00:00+00:00",
            "results": [{"action": "isolate_host", "status": "success"}],
        },
        {
            "action_id": "newer",
            "host": "airdr-target",
            "status": "executed",
            "created_at": "2026-11-16T11:00:00+00:00",
            "results": [{"action": "isolate_host", "status": "success"}],
        },
    ]
    with _socket_always_connects():
        results = LocalHostHealthReader(action_lister=lambda: actions).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["arm_isolation_action_id"] == "newer"


def test_arm_isolation_action_id_scoped_to_the_right_host():
    actions = [
        {
            "action_id": "abc123",
            "host": "airdr-siem",
            "status": "executed",
            "created_at": "2026-11-16T10:00:00+00:00",
            "results": [{"action": "isolate_host", "status": "success"}],
        }
    ]
    with _socket_always_connects():
        results = LocalHostHealthReader(action_lister=lambda: actions).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    siem_row = next(r for r in results if r["id"] == "airdr-siem")
    assert target_row["arm_isolation_action_id"] is None
    assert siem_row["arm_isolation_action_id"] == "abc123"


def test_arm_isolation_never_checked_for_proxmox_node_targets():
    # isolate_host is a VM-guest concept - a Proxmox node has no entity of
    # its own ARM could have isolated.
    actions = [
        {
            "action_id": "abc123",
            "host": "pve-node-1",
            "status": "executed",
            "created_at": "2026-11-16T10:00:00+00:00",
            "results": [{"action": "isolate_host", "status": "success"}],
        }
    ]
    with _socket_always_connects():
        results = LocalHostHealthReader(action_lister=lambda: actions).get_host_health()
    node_row = next(r for r in results if r["id"] == "pve-node-1")
    assert node_row["arm_isolation_action_id"] is None


def test_arm_isolation_action_lister_failure_degrades_cleanly():
    # Never-raise discipline: the lister itself blowing up must not break
    # the whole Hosts screen.
    def _boom():
        raise RuntimeError("OpenSearch is down")

    with _socket_always_connects():
        results = LocalHostHealthReader(action_lister=_boom).get_host_health()
    target_row = next(r for r in results if r["id"] == "airdr-target")
    assert target_row["arm_isolation_action_id"] is None
    assert target_row["status"] == "reachable"


def test_kafka_host_is_probed_on_ssh_not_the_firewalled_broker_port():
    kafka = next(t for t in DEFAULT_HOST_TARGETS if t.id == "airdr-kafka")
    assert kafka.port == 22



# --- AIRDR_HOST_TARGETS (inventory for deployments other than the VM lab) ---

import json as _json

import pytest as _pytest

from backend.host_health import DEFAULT_HOST_TARGETS as _DEFAULTS
from backend.host_health import host_targets_from_env


def test_host_targets_from_env_unset_keeps_default(monkeypatch):
    monkeypatch.delenv("AIRDR_HOST_TARGETS", raising=False)
    assert host_targets_from_env() is None
    assert LocalHostHealthReader(targets=host_targets_from_env()).targets is _DEFAULTS


def test_host_targets_from_env_parses_and_fills_defaults(monkeypatch):
    monkeypatch.setenv("AIRDR_HOST_TARGETS", _json.dumps([
        {"id": "airdr-target", "ip": "airdr-target", "port": 22, "role": "protected host"},
        {"id": "kafka", "label": "Kafka", "ip": "kafka", "port": "9092", "checked_via": "TCP:9092 (broker)"},
    ]))
    t = host_targets_from_env()
    assert [x.id for x in t] == ["airdr-target", "kafka"]
    assert t[0].label == "airdr-target" and t[0].kind == "vm" and t[0].checked_via == "TCP:22"
    assert t[1].port == 9092 and t[1].label == "Kafka" and t[1].checked_via == "TCP:9092 (broker)"


def test_host_targets_from_env_rejects_bad_value(monkeypatch):
    monkeypatch.setenv("AIRDR_HOST_TARGETS", "[]")
    with _pytest.raises(ValueError):
        host_targets_from_env()
    monkeypatch.setenv("AIRDR_HOST_TARGETS", "{not json")
    with _pytest.raises(ValueError):
        host_targets_from_env()
