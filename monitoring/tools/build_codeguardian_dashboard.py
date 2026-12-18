# ruff: noqa: E501 - PromQL strings are kept on one line for readability
"""Generates monitoring/grafana/dashboards/codeguardian/codeguardian.json (run: python monitoring/tools/build_codeguardian_dashboard.py)."""
import json
from pathlib import Path

DS = {"type": "prometheus", "uid": "Prometheus"}
panels, pid = [], 0


def add(kind, title, targets, x, y, w, h, unit=None, extra=None, desc=""):
    global pid
    pid += 1
    p = {"id": pid, "type": kind, "title": title, "description": desc, "datasource": DS,
         "gridPos": {"x": x, "y": y, "w": w, "h": h},
         "targets": [{"datasource": DS, "refId": chr(65 + i), "expr": e, "legendFormat": lf,
                      **({"instant": True} if kind in ("stat", "piechart", "bargauge") else {})}
                     for i, (e, lf) in enumerate(targets)],
         "fieldConfig": {"defaults": {}, "overrides": []}, "options": {}}
    if unit:
        p["fieldConfig"]["defaults"]["unit"] = unit
    if extra:
        for k, v in extra.items():
            p.setdefault(k, {}).update(v) if isinstance(v, dict) else p.__setitem__(k, v)
    panels.append(p)


def row(title, y):
    global pid
    pid += 1
    panels.append({"id": pid, "type": "row", "title": title, "collapsed": False,
                   "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}, "panels": []})


stat_opts = {"options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "value", "graphMode": "none"}}
row("Pipeline overview", 0)
add("stat", "Services up", [('sum(up{job="codeguardian"})', "up")], 0, 1, 4, 4, extra=stat_opts,
    desc="How many of the 9 CodeGuardian containers Prometheus can scrape")
add("stat", "Scans finished", [('sum(round(increase(codeguardian_scans_total[$__range])))', "scans")], 4, 1, 4, 4, extra=stat_opts)
add("stat", "Failed scans", [('sum(round(increase(codeguardian_scans_total{status="failed"}[$__range])))', "failed")], 8, 1, 4, 4,
    extra={**stat_opts, "fieldConfig": {"defaults": {"thresholds": {"mode": "absolute", "steps": [
        {"color": "green", "value": None}, {"color": "red", "value": 1}]}}}})
add("stat", "PRs blocked", [('sum(round(increase(codeguardian_gate_decisions_total{decision="BLOCK"}[$__range])))', "blocked")], 12, 1, 4, 4,
    extra={**stat_opts, "fieldConfig": {"defaults": {"color": {"mode": "fixed", "fixedColor": "red"}}}})
add("stat", "PRs approved", [('sum(round(increase(codeguardian_gate_decisions_total{decision="APPROVE"}[$__range])))', "approved")], 16, 1, 4, 4,
    extra={**stat_opts, "fieldConfig": {"defaults": {"color": {"mode": "fixed", "fixedColor": "green"}}}})
add("stat", "Scan p95 duration", [('histogram_quantile(0.95, sum by (le) (rate(codeguardian_scan_duration_seconds_bucket[$__range])))', "p95")],
    20, 1, 4, 4, unit="s", extra=stat_opts)

add("piechart", "Gate decisions", [('sum by (decision) (round(increase(codeguardian_gate_decisions_total[$__range])))', "{{decision}}")],
    0, 5, 8, 8, extra={"options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "pieType": "donut", "legend": {"displayMode": "table", "placement": "right", "values": ["value"]}}})
add("bargauge", "Findings by stage (scanner → validator)", [('sum by (stage) (round(increase(codeguardian_findings_total[$__range])))', "{{stage}}")],
    8, 5, 8, 8, extra={"options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "orientation": "horizontal", "displayMode": "gradient"}},
    desc="candidate = raw scanner output, validated = kept by the Validator Agent, rejected = false positives removed")
add("timeseries", "Scans per mode and status", [('sum by (mode, status) (increase(codeguardian_scans_total[5m]))', "{{mode}} / {{status}}")],
    16, 5, 8, 8)

row("Agents (A2A) and tools (MCP)", 13)
add("timeseries", "A2A calls / min by agent", [('sum by (agent, skill) (rate(codeguardian_a2a_calls_total[5m])) * 60', "{{agent}}.{{skill}}")], 0, 14, 12, 8, unit="short")
add("timeseries", "A2A call p95 latency", [('histogram_quantile(0.95, sum by (le, agent) (rate(codeguardian_a2a_call_duration_seconds_bucket[5m])))', "{{agent}}")], 12, 14, 12, 8, unit="s")
add("timeseries", "MCP tool calls / min", [('sum by (server, tool) (rate(codeguardian_mcp_tool_calls_total[5m])) * 60', "{{server}}:{{tool}}")], 0, 22, 12, 8, unit="short")
add("timeseries", "MCP tool p95 latency", [('histogram_quantile(0.95, sum by (le, tool) (rate(codeguardian_mcp_tool_call_duration_seconds_bucket[5m])))', "{{tool}}")], 12, 22, 12, 8, unit="s")
add("bargauge", "Errors (A2A + MCP)", [('sum by (agent) (round(increase(codeguardian_a2a_calls_total{status="error"}[$__range])))', "a2a {{agent}}"),
                                      ('sum by (tool) (round(increase(codeguardian_mcp_tool_calls_total{status="error"}[$__range])))', "mcp {{tool}}")],
    0, 30, 12, 7, extra={"options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "orientation": "horizontal"}})
add("timeseries", "LLM tokens / min by agent", [('sum by (agent) (rate(codeguardian_llm_tokens_total[5m])) * 60', "{{agent}}")], 12, 30, 12, 7,
    desc="Azure OpenAI token usage - stays empty in offline mode")

row("HTTP (all services)", 37)
add("timeseries", "Requests / sec by service", [('sum by (app_name) (rate(fastapi_requests_total{path!="/metrics"}[1m]))', "{{app_name}}")], 0, 38, 12, 8, unit="reqps")
add("timeseries", "HTTP p95 latency by service", [('histogram_quantile(0.95, sum by (le, app_name) (rate(fastapi_requests_duration_seconds_bucket{path!="/metrics"}[5m])))', "{{app_name}}")], 12, 38, 12, 8, unit="s")
add("table", "Service health", [('up{job="codeguardian"}', "")], 0, 46, 24, 7,
    extra={"targets": None, "transformations": [{"id": "labelsToFields", "options": {}}],
           "fieldConfig": {"defaults": {"mappings": [{"type": "value", "options": {"0": {"text": "DOWN", "color": "red"}, "1": {"text": "UP", "color": "green"}}}]}}})
panels[-1]["targets"] = [{"datasource": DS, "refId": "A", "expr": 'up{job="codeguardian"}', "instant": True, "format": "table"}]

dash = {"uid": "codeguardian-overview", "title": "CodeGuardian AI - Pipeline Overview", "tags": ["codeguardian"],
        "timezone": "browser", "schemaVersion": 39, "version": 1, "refresh": "10s",
        "time": {"from": "now-1h", "to": "now"}, "panels": panels, "templating": {"list": []}, "editable": True}
out = Path(__file__).resolve().parents[1] / "grafana/dashboards/codeguardian/codeguardian.json"
out.write_text(json.dumps(dash, indent=1))
print("written", out, len(panels), "panels")
