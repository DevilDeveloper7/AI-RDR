from datetime import datetime, timezone

from backend.pipeline_health import RETIRED_COMPONENTS, PipelineHealthReader

NOW = datetime(2026, 12, 3, 12, 10, tzinfo=timezone.utc)


class _Resp:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        return self._body


def _reader(**kw):
    defaults = dict(
        latest_detection=lambda: {"@timestamp": "2026-12-03T12:05:00+00:00", "model_version": "v5"},
        list_actions=lambda: [],
        m4_url="http://10.20.0.66:5004",
        kafka_host="10.20.0.67",
        http_get=lambda url, timeout: _Resp(200, {"status": "ok", "mode": "live", "abusech_key": "set", "otx_key": "missing"}),
        tcp_status=lambda host, port, timeout: "reachable",
        now=lambda: NOW,
    )
    defaults.update(kw)
    return PipelineHealthReader(**defaults)


def _by_id(rows):
    return {r["id"]: r for r in rows}


def test_fresh_detection_means_pipeline_active():
    row = _by_id(_reader().components())["detection_pipeline"]
    assert row["status"] == "active"
    assert "5 min ago" in row["detail"]


def test_old_detection_means_pipeline_stale():
    old = lambda: {"@timestamp": "2026-12-03T11:00:00+00:00"}
    assert _by_id(_reader(latest_detection=old).components())["detection_pipeline"]["status"] == "stale"


def test_no_detection_or_failing_store_is_unknown():
    def boom():
        raise RuntimeError("opensearch down")

    assert _by_id(_reader(latest_detection=lambda: None).components())["detection_pipeline"]["status"] == "unknown"
    assert _by_id(_reader(latest_detection=boom).components())["detection_pipeline"]["status"] == "unknown"


def test_kafka_broker_port_is_never_probed_and_status_is_inferred():
    probed = []

    def tcp(host, port, timeout):
        probed.append(port)
        return "reachable"

    rows = _by_id(_reader(tcp_status=tcp).components())
    assert probed == [22]  # SSH only - 9092 is firewalled to target/ml by design
    assert rows["kafka"]["status"] == "active"
    assert "not probed" in rows["kafka"]["detail"]


def test_kafka_unknown_when_pipeline_stale_and_unreachable_when_vm_down():
    stale = lambda: {"@timestamp": "2026-12-03T11:00:00+00:00"}
    assert _by_id(_reader(latest_detection=stale).components())["kafka"]["status"] == "unknown"
    down = lambda h, p, t: "unreachable"
    assert _by_id(_reader(tcp_status=down).components())["kafka"]["status"] == "unreachable"


def test_m4_mock_mode_is_disclosed():
    get = lambda url, timeout: _Resp(200, {"status": "ok", "mode": "MOCK", "abusech_key": "missing"})
    row = _by_id(_reader(http_get=get).components())["m4_threat_intel"]
    assert row["status"] == "active" and row["mode"] == "MOCK"
    assert "not from the live abuse.ch API" in row["detail"]


def test_m4_unreachable_and_unconfigured():
    def boom(url, timeout):
        raise OSError("refused")

    assert _by_id(_reader(http_get=boom).components())["m4_threat_intel"]["status"] == "unreachable"
    assert _by_id(_reader(m4_url=None).components())["m4_threat_intel"]["status"] == "unknown"


def test_watcher_reports_flag_and_last_case(monkeypatch):
    monkeypatch.setenv("LOCAL_FAST_FREEZE_ENABLED", "1")
    actions = lambda: [{"playbook_id": "PB-FAST-FREEZE", "created_at": "2026-12-03T12:00:10.809122+00:00"}]
    row = _by_id(_reader(list_actions=actions).components())["fast_local_watcher"]
    assert row["status"] == "enabled"
    assert "2026-12-03 12:00:10" in row["detail"]
    monkeypatch.setenv("LOCAL_FAST_FREEZE_ENABLED", "0")
    assert _by_id(_reader().components())["fast_local_watcher"]["status"] == "disabled"


def test_retired_list_names_wazuh():
    assert any("Wazuh" in r["name"] for r in RETIRED_COMPONENTS)
