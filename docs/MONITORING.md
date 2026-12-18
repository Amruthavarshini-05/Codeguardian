# Monitoring and logs: Prometheus, Grafana and ELK

Everything runs in containers with `docker compose`. Next to the 9 CodeGuardian containers, the stack adds:

| Container | Image (Docker Hub) | What it does | URL on your PC |
|---|---|---|---|
| alertmanager | `prom/alertmanager:v0.27.0` | Receives firing alerts from Prometheus and posts them to **Slack** | http://localhost:9093 |
| prometheus | `prom/prometheus:v2.55.1` | Scrapes `/metrics` from all 9 services every 15 s, stores 7 days and evaluates alert rules | http://localhost:9090 |
| grafana | `grafana/grafana:11.3.0` | Dashboards. The datasource and dashboards are provisioned automatically | http://localhost:3000 |
| node-exporter | `prom/node-exporter:v1.8.2` | CPU, memory, disk and network of the Docker host or VM | (internal) |
| grafana-dashboards | `python:3.12-alpine` | One-shot init container. It downloads community dashboards from grafana.com, then exits | — |

```
 orchestrator ─┐
 5 agents ─────┼─ GET /metrics ◄── Prometheus ◄── Grafana ◄── you (browser)
 3 MCP servers ┘                    ▲    │
 node-exporter ─────────────────────┘    └─ alert_rules.yml (service down, 5xx, failed / slow scans)
```

## Dashboards (not built from scratch)

| Folder in Grafana | Dashboard | Source |
|---|---|---|
| Community (grafana.com) | **FastAPI Observability** (ID 16110) | https://grafana.com/grafana/dashboards/16110 |
| Community (grafana.com) | **Node Exporter Full** (ID 1860) | https://grafana.com/grafana/dashboards/1860 |
| CodeGuardian | **CodeGuardian AI – Pipeline Overview** (home page) | `monitoring/grafana/dashboards/codeguardian/codeguardian.json` |

* **16110** expects specific metric names: `fastapi_app_info`, `fastapi_requests_total`, `fastapi_responses_total`, `fastapi_requests_duration_seconds`, `fastapi_exceptions_total` and `fastapi_requests_in_progress`, each labelled with `app_name`. `common/metrics.py` exports exactly these names from every service, so the dashboard works unchanged. Pick a service in the **app_name** drop-down at the top.
* The original 16110 also has Loki (logs) and Tempo (traces) panels. This stack has no Loki or Tempo, so the fetcher removes those panels instead of showing errors. Our logs and traces go to Azure Log Analytics and Application Insights.
* The fetcher rewrites `${DS_PROMETHEUS}` to the provisioned datasource (uid `Prometheus`). To add more community dashboards, set `GRAFANA_DASHBOARD_IDS=16110,1860,<id>` in `.env` and run `docker compose up -d grafana-dashboards grafana`.
* If grafana.com cannot be reached (offline or a proxy), the stack still starts. In that case: **Dashboards → New → Import → enter 16110 → Load → choose the Prometheus datasource → Import**.

## Metrics exported

| Metric | Labels | Meaning |
|---|---|---|
| `fastapi_*` (6 metrics above) | `app_name`, `method`, `path`, `status_code` | HTTP traffic, latency, errors and in-flight requests per service (used by 16110) |
| `codeguardian_scans_total` | `mode`, `status` | Finished scans: completed, approved, blocked, failed, overridden |
| `codeguardian_scan_duration_seconds` | `mode` | End-to-end scan time (histogram) |
| `codeguardian_gate_decisions_total` | `decision` | PR gate APPROVE / BLOCK |
| `codeguardian_findings_total` | `stage` | candidate, validated, rejected (false positives removed by the Validator Agent) |
| `codeguardian_report_defects_total` | — | Defects caught by the Report Validation Agent |
| `codeguardian_llm_tokens_total` | `agent` | Azure OpenAI tokens per agent |
| `codeguardian_a2a_calls_total` / `_duration_seconds` | `agent`, `skill`, `status` | Agent-to-agent calls |
| `codeguardian_mcp_tool_calls_total` / `_duration_seconds` | `server`, `tool`, `status` | MCP tool calls |

The business metrics are fed by the same `telemetry.metric()` events that already go to Log Analytics, so Grafana and Azure Monitor always show the same numbers.

## Alerts → Slack (Prometheus → Alertmanager → Slack)

```
Prometheus (evaluates alert_rules.yml every 15 s) ──► Alertmanager (group, dedupe, route) ──► Slack channel
```

| Alert | Fires when | Severity |
|---|---|---|
| **ContainerDown** | any scraped container (9 app services, plus Grafana, node-exporter and Alertmanager) is unreachable for 1 min | critical |
| **ServiceHighCPU** | a CodeGuardian service uses more than **80%** of a CPU core for 2 min (`process_cpu_seconds_total`) | warning |
| **HostHighCPU** | total CPU of the Docker host is above **80%** for 2 min (node-exporter) | warning |
| HostHighMemory | host memory is more than 90% used for 5 min | warning |
| CodeGuardianHigh5xxRate | more than 5% of a service's responses are 5xx for 5 min | warning |
| CodeGuardianScanFailures | any scan failed in the last 15 min | warning |
| CodeGuardianSlowScans | p95 scan duration is over 5 min | warning |

Slack gets a red **FIRING** message when an alert starts and a green **RESOLVED** message when it ends. It's reminded every 2 hours while an alert keeps firing. While a service is down, its warnings are muted (inhibit rule).

### Set up Slack (once, about 5 minutes)
1. In Slack, create a channel such as `#codeguardian-alerts`.
2. Go to https://api.slack.com/apps → **Create New App** → **From scratch**, give it a name (for example *CodeGuardian Alerts*) and pick your workspace.
3. **Incoming Webhooks** → turn on → **Add New Webhook to Workspace** → choose the channel → **Allow**.
4. Copy the webhook URL (`https://hooks.slack.com/services/...`) into `.env` as `SLACK_WEBHOOK_URL=...`. Never commit it.
5. Run `docker compose up -d --force-recreate alertmanager`.

### Test it
```powershell
# 1) a test message straight away
powershell -ExecutionPolicy Bypass -File monitoring\alertmanager\send_test_alert.ps1

# 2) real "container down": stop one agent, wait about 1.5 min, check Slack, then start it again (RESOLVED message)
docker compose stop scanner-agent
docker compose start scanner-agent

# 3) real "CPU above 80%": load all CPUs of the Docker host for 4 minutes
docker run --rm alpine sh -c 'for i in $(seq $(nproc)); do yes > /dev/null & done; sleep 240'
```
You can see alerts at http://localhost:9090/alerts (pending, then firing) and http://localhost:9093 (Alertmanager).

## Quick checks

```powershell
Invoke-WebRequest http://localhost:8080/metrics | Select-Object -Expand Content | Select-String codeguardian_scans_total
start http://localhost:9090/targets        # all 9 codeguardian targets + node + prometheus should be UP
start http://localhost:3000                # admin / GRAFANA_ADMIN_PASSWORD
```

## Logs: ELK stack (Elasticsearch + Filebeat + Kibana)

Prometheus and Grafana answer *"is something wrong?"*. The ELK containers answer *"what exactly happened?"* by collecting every log line of the 9 services in one place, searchable by `scan_id`.

| Container | Image | What it does | URL |
|---|---|---|---|
| elasticsearch | `docker.elastic.co/elasticsearch/elasticsearch:8.17.0` | Stores and indexes the logs (single node, security off: local only) | (internal) |
| filebeat | `docker.elastic.co/beats/filebeat:8.17.0` | Reads Docker's log files and ships the CodeGuardian containers' logs | (internal) |
| kibana | `docker.elastic.co/kibana/kibana:8.17.0` | UI to search, filter and chart the logs | http://localhost:5601 |
| kibana-setup | `python:3.12-alpine` | One-shot: creates the **CodeGuardian logs** data view and saved search | — |

```
 9 services ── JSON logs on stdout ──► Docker log files ──► Filebeat ──► Elasticsearch ──► Kibana
                {"scan_id": ..., "msg": ...}                (parse JSON,      (store,        (Discover,
                                                              add service)     search)        dashboards)
```

* Only containers labelled `codeguardian.logs=true` (all 9 app services, set in `docker-compose.yml`) are shipped. Other apps on your PC are ignored.
* Each log's JSON is parsed into `cg.*` fields: `cg.scan_id`, `cg.level`, `cg.msg`, `cg.logger`, plus `cg.duration_ms` for spans and `cg.metric` / `cg.value` for metric events. `service.name` is the compose service name.
* **Use it:** open http://localhost:5601 → ☰ → **Discover**. The data view **CodeGuardian logs** is selected. Set the time to *Last 15 minutes*, then search, for example:
  * `cg.scan_id : "scan-a32f334e742e"` follows one scan through every container
  * `cg.level : "ERROR"` shows only errors
  * `service.name : "validator-agent" and cg.msg : "span"` shows the validator's timed steps
  * `cg.metric : "gate_decision"` shows the PR gate decisions
* Memory: Elasticsearch plus Kibana need about 1.5 GB of RAM. If Docker Desktop is short on memory, give it more (Settings → Resources) or set `ES_HEAP=384m`.
* Elasticsearch has no password here because this is a local development setup. For a shared or production environment, turn on `xpack.security`.

## In Azure

Every Container App also serves `/metrics`. The Azure deployment keeps using Log Analytics and Application Insights (see `infra/monitoring/`). The Prometheus and Grafana stack is the container-based monitoring for the docker-compose environment. To bring the same dashboards to Azure later, you can point Azure Monitor managed Prometheus and Azure Managed Grafana at these endpoints and import the same dashboard JSON files.
