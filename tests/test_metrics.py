"""Prometheus /metrics endpoints and the community-dashboard preparation."""
import importlib.util
import json
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]


def test_orchestrator_exposes_dashboard_16110_metrics():
    from services.orchestrator.main import app

    client = TestClient(app)
    client.get("/health")
    body = client.get("/metrics").text
    assert 'fastapi_app_info{app_name="orchestrator"} 1.0' in body
    assert 'fastapi_requests_total{app_name="orchestrator",method="GET",path="/health"}' in body
    assert "fastapi_requests_duration_seconds_bucket" in body
    assert "codeguardian_gate_decisions_total" in body


def test_agent_exposes_metrics_with_route_templates():
    from services.scanner_agent.main import app

    client = TestClient(app)
    client.get("/.well-known/agent-card.json")
    body = client.get("/metrics").text
    assert 'app_name="scanner-agent"' in body
    assert 'path="/.well-known/agent-card.json"' in body


def test_business_metric_events_reach_prometheus():
    from common.metrics import GATE, SCANS
    from common.telemetry import metric

    before = GATE.labels("BLOCK")._value.get()
    metric("gate_decision", 1, decision="BLOCK")
    metric("scan_completed", 1, mode="pr", status="blocked")
    assert GATE.labels("BLOCK")._value.get() == before + 1
    assert SCANS.labels("pr", "blocked")._value.get() >= 1


def test_dashboard_fetcher_points_prometheus_and_drops_loki_tempo():
    spec = importlib.util.spec_from_file_location("fetch", ROOT / "monitoring/dashboard-fetcher/fetch_dashboards.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    raw = {"__inputs": [{"name": "DS_PROMETHEUS"}], "id": 7, "panels": [
        {"type": "timeseries", "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"}, "targets": [{}]},
        {"type": "logs", "datasource": {"type": "loki", "uid": "${DS_LOKI}"}, "targets": [{}]}]}
    dash, removed = mod.prepare(raw, "16110")
    assert removed == 1 and len(dash["panels"]) == 1
    assert dash["panels"][0]["datasource"]["uid"] == "Prometheus"
    assert "__inputs" not in dash and dash["id"] is None


def test_provisioned_dashboard_is_valid_json():
    dash = json.loads((ROOT / "monitoring/grafana/dashboards/codeguardian/codeguardian.json").read_text())
    assert dash["uid"] == "codeguardian-overview" and len(dash["panels"]) > 10


def test_elk_ships_only_codeguardian_containers():
    import yaml

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    fb = yaml.safe_load((ROOT / "monitoring/elk/filebeat.yml").read_text())
    assert compose["x-common"]["labels"]["codeguardian.logs"] == "true"
    for svc in ("orchestrator", "scanner-agent", "repo-mcp"):
        assert compose["services"][svc]["labels"]["codeguardian.logs"] == "true"
    drop = next(p["drop_event"] for p in fb["processors"] if "drop_event" in p)
    assert drop["when"]["not"]["equals"]["container.labels.codeguardian_logs"] == "true"
    assert {"elasticsearch", "filebeat", "kibana", "kibana-setup"} <= set(compose["services"])


def test_slack_alerting_is_wired():
    import yaml

    rules = yaml.safe_load((ROOT / "monitoring/prometheus/alert_rules.yml").read_text())
    names = {r["alert"]: r for g in rules["groups"] for r in g["rules"]}
    assert names["ContainerDown"]["expr"] == "up == 0"
    assert "> 80" in names["HostHighCPU"]["expr"] and "> 80" in names["ServiceHighCPU"]["expr"]
    prom = yaml.safe_load((ROOT / "monitoring/prometheus/prometheus.yml").read_text())
    assert prom["alerting"]["alertmanagers"][0]["static_configs"][0]["targets"] == ["alertmanager:9093"]
    am = yaml.safe_load((ROOT / "monitoring/alertmanager/alertmanager.yml").read_text())
    slack = am["receivers"][0]["slack_configs"][0]
    assert slack["api_url_file"] == "/etc/alertmanager/slack_webhook_url" and slack["send_resolved"] is True
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    assert compose["services"]["alertmanager"]["configs"][0]["source"] == "slack_webhook_url"
    assert "SLACK_WEBHOOK_URL" in compose["configs"]["slack_webhook_url"]["content"]
