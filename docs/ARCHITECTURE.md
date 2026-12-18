# CodeGuardian AI – Architecture

![CodeGuardian AI architecture](architecture.png)

*(Vector version: [architecture.svg](architecture.svg); regenerate with `python docs/make_architecture_diagram.py`.)*

## 1. Components

| Layer | Component | Runs as | Responsibility |
|---|---|---|---|
| Entry | **Orchestrator Agent** | Container App, **external** ingress | REST API, GitHub webhook, LangGraph workflow, retries, human approval, persistence, signed report links |
| Agents (A2A) | **Repo Scanner Agent** | internal | Plan → act → observe → reflect: rank risky files, run analysers via MCP, LLM review of top files, evidence check, dedupe, RAG citations |
| | **Code Validation Agent** | internal | Evidence must exist at the lines; memory suppression; real / reachable / mitigated / severity / confidence verdict; guard-rails on the LLM |
| | **Report Generator Agent** | internal | Groups and orders findings, new/existing/fixed, secret masking, repairs defects, renders HTML/PDF/JSON |
| | **Report Validation Agent** | internal (+ Foundry-hosted agent) | 9 mechanical checks in Python; judgement checks via Foundry Agent Service or Azure OpenAI |
| | **PR Gate Agent** | internal | Deterministic policy, check run with annotations, review |
| Tools (MCP) | **repo-mcp** | internal | `clone_repo, file_inventory, list_files, read_file, read_lines, search_code, get_file_hash` (sandboxed, read-only) |
| | **analysis-mcp** | internal | `run_semgrep, run_bandit, run_linter, run_dependency_audit, run_secret_scan, run_builtin_rules, run_all` → normalised Finding JSON |
| | **github-mcp** | internal | `get_pr_files, get_pr_diff, create_check_run, update_check_run, submit_review, post_comment` |
| Azure | Azure OpenAI | PaaS | `chat` deployment (reasoning, validation, judgement), `embed` deployment (RAG) |
| | Azure AI Search | PaaS | `cg-knowledge` index (hybrid search) and semantic memory |
| | Cosmos DB (NoSQL) | PaaS | `findings`, `feedback`, `runs`, `overrides` (partition `/repo`), `deliveries` (TTL) |
| | Blob Storage / Azure Files | PaaS | Reports; shared `/work` clone volume; `/data` checkpoints |
| | Key Vault, managed identity | PaaS | Secret references; secretless access everywhere |
| | Foundry Agent Service | PaaS | Hosted `report-validator` agent (agent as a service) |
| | App Insights + Log Analytics | PaaS | Traces, metrics, dashboard |

## 2. Workflow (LangGraph)

```mermaid
flowchart LR
  S([START]) --> P[prepare_repo]
  P -- Send per file group --> SC[scan ×N]
  P -- error --> F[fail: BLOCK]
  SC --> VF[validate_findings]
  VF --> BR[build_report]
  BR --> VR[validate_report]
  VR -- approved & full --> PUB[publish]
  VR -- approved & PR --> D[decide_pr]
  VR -- defects & retry < 2 --> BR
  VR -- defects & retries exhausted --> F
  D --> PUB
  PUB -- PR blocked --> H[human_review ⏸ interrupt]
  PUB -- otherwise --> E([END])
  H --> E
  F --> E
```

* **State** (`ScanState`): scan_id, repo, ref, mode, handle, commit, file_inventory, file_groups, `candidate_findings` (list reducer — merges the parallel branches), validated_findings, rejected, suppressed, report_draft, report_status, report_validation, retry_count, decision, check_run_id, artifacts, override, status, `errors` (reducer), deadline.
* **Fail closed**: every node is wrapped — any exception, A2A timeout (one retry), or exceeded global time budget is captured into `errors` and routed to `fail`, which posts a failing check in PR mode.
* **Checkpointing**: `SqliteSaver` on the Azure Files `/data` share (thread id = scan id), so a blocked PR can wait for a reviewer across restarts. For multi-replica production, swap for a Postgres checkpointer.
* **Human-in-the-loop**: `human_review` calls `interrupt()`; `POST /scans/{id}/override` resumes with `Command(resume=...)`. Only users in `OVERRIDE_ALLOWED_USERS` can override; a reason is mandatory.

## 3. Sequence – PR gate

```mermaid
sequenceDiagram
  participant GH as GitHub
  participant O as Orchestrator
  participant G as github-mcp
  participant S as Scanner
  participant A as analysis-mcp
  participant V as Validator
  participant R as Report + Report Validator
  participant PG as PR Gate
  GH->>O: pull_request webhook (X-Hub-Signature-256)
  O->>O: verify HMAC, filter action, de-dup delivery id, 202
  O->>G: create_check_run (in_progress)
  O->>G: get_pr_files
  O->>S: A2A scan_diff (changed + importing files)
  S->>A: MCP run_all
  S-->>O: candidate findings
  O->>V: A2A validate_findings
  O->>R: A2A build_report / validate_report (loop on defects)
  O->>PG: A2A decide_pr  (policy in code)
  O->>PG: A2A publish_result
  PG->>G: update_check_run (annotations) + submit_review
  G->>GH: Checks API / Reviews API
```

## 4. Finding schema

`common/models.py` implements the spec schema exactly (id, category, severity, title, file_path, start_line, end_line, evidence, explanation, rule_id, cwe, owasp, suggested_fix, confidence, validated) plus extensions: `tool` (which detectors agreed), `references` (RAG citations / advisory ids), `fingerprint` (sha256 of weakness family + path + normalised snippet), `change_status` (new / existing / fixed), `validation_note`.

## 5. Concept-to-code map

| Concept | Implementation |
|---|---|
| Perceive, reason, act, learn | Scanner reads code (repo-mcp) → ranks and reasons → calls tools → feedback/memory changes later runs |
| Single → multi-agent | Phase-5 scanner alone vs. five A2A agents; `evaluation/evaluate.py` reports both stages |
| Planning loop | `services/scanner_agent/agent.py` (`rank_files`, budgets, evidence reflection) |
| LangChain | `AzureChatOpenAI.with_structured_output`, prompts, `security_knowledge_search` tool (`rag/tool.py`) |
| LangGraph | `services/orchestrator/graph.py`: conditional edges, Send fan-out with reducer, retries, interrupt, SQLite checkpointer |
| RAG | `rag/` heading-based chunking with metadata, Azure AI Search hybrid query, citations in every finding |
| MCP | `mcp_servers/*` FastMCP over streamable HTTP; `common/mcp_runtime.py` client |
| A2A | `common/a2a.py` agent cards + JSON-RPC `message/send`, signed service tokens |
| Memory | Short-term: graph state + checkpoints. Long-term: Cosmos `findings`/`feedback`/`runs`/`overrides`. Semantic: similar confirmed findings raise confidence |
| Agent chains | Sequential scan → validate → report → validate report → decide; parallel fan-out per file group |
| Microsoft Agent Framework / Foundry | `maf_track/` workflows and MAF PR Gate Agent; `services/report_validator_agent/foundry_client.py` + `infra/foundry/` |
| Containers and deployment | One Dockerfile per service, `docker-compose.yml`, `infra/deploy.sh` (ACR Tasks + Container Apps YAML) |
| Evaluation | `evaluation/` precision/recall/F1, PR accuracy, prompt and retrieval experiments |

## 6. Security and Responsible AI controls

| Risk | Control in this code |
|---|---|
| Prompt injection via code/comments/docs | Files are wrapped as `<repository_file>` data with explicit instructions; injection phrases are detected and reported (`scope.prompt_injection_attempts`); the LLM cannot reject findings confirmed by ≥2 deterministic tools nor downgrade more than one level; gate decision is code. Tested: `test_prompt_injection_does_not_change_decision`, PR-08 |
| Hallucinated paths, lines, CVEs | LLM findings dropped unless evidence matches the file; validator re-reads lines; report validator checks paths, ranges, evidence, CVE provenance |
| Over-reliance on automation | Branch protection + required human review; override audit trail; fail closed |
| Secrets exposure | Managed identity + Key Vault refs; secrets masked in reports and logs (`mask_secrets`); Gitleaks in pre-commit and scans |
| Excess permissions | Read-only clone token; write scope only in github-mcp; internal ingress for 8 of 9 apps; per-service audience on A2A/MCP tokens |
| Sensitive code to the model | Azure OpenAI in your tenant/region; `DENY_GLOBS` excludes keys, env files, customer data |
| Runaway cost or loops | Token budget per scan, max files / LLM files / tool calls, timeouts, retry limit, recursion limit, 1–5 replicas, budget alert |
| Unsafe execution | Repository code is never executed; git hooks disabled; analysers run with fixed argv in a separate container |

## 7. Observability and monitoring

| Layer | Local (docker compose) | Azure |
|---|---|---|
| Metrics | Prometheus scrapes `/metrics` on all 9 services (`common/metrics.py`) | Log Analytics `metric` events, Application Insights |
| Dashboards | Grafana: community *FastAPI Observability* (16110), *Node Exporter Full* (1860), and *CodeGuardian Pipeline Overview* | Log Analytics workbook (`infra/monitoring/workbook_queries.kql`) |
| Alerts | Prometheus rules (`monitoring/prometheus/alert_rules.yml`) | Azure Monitor log alert |
| Logs / traces | JSON logs with `scan_id` → Filebeat → Elasticsearch → Kibana (ELK) | ContainerAppConsoleLogs, Application Insights |

See [MONITORING.md](MONITORING.md).
