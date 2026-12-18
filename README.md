# CodeGuardian AI

**An agentic AI code review, vulnerability scanning and pull-request security gate on Microsoft Azure.**

Six cooperating agents scan a repository (or a PR diff), confirm every finding against the real code, explain it with grounded OWASP/CWE references, validate the report, and approve or block the pull request — with a deterministic, auditable gate policy and a human override path.

![Architecture](docs/architecture.png)

| Item | Where |
|---|---|
| Architecture, data flow, concept-to-code map | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Design note + LangGraph vs Microsoft Agent Framework comparison | [docs/DESIGN_NOTE.md](docs/DESIGN_NOTE.md) |
| Evaluation sheet (precision, recall, PR accuracy, prompt/RAG experiments) | [docs/EVALUATION.md](docs/EVALUATION.md) |
| 20-minute demo script | [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) |
| Sample reports (HTML, PDF, JSON) for the seeded repository | [docs/sample_reports/](docs/sample_reports/) |
| Azure deployment script | [infra/deploy.sh](infra/deploy.sh) |
| GitHub App + branch protection | [infra/github_setup.md](infra/github_setup.md) |

---

## 1. What it does

**Flow A – full repository scan.** `POST /scans` → clone (repo-mcp) → fan-out scan per file group (Scanner Agent: Semgrep, Bandit, Ruff, pip-audit, Gitleaks and an AST analyser through analysis-mcp, plus LLM review of the riskiest files with RAG) → Code Validation Agent (evidence check, memory, verdict) → Report Generator → Report Validation Agent (mechanical checks + Foundry/LLM judgement; loops back on defects) → HTML/PDF/JSON stored in Blob, findings in Cosmos DB.

**Flow B – PR gate.** GitHub webhook (HMAC verified, de-duplicated) → check run *in progress* → same workflow on changed files + files that import them → PR Gate Agent applies the [policy](common/gate_policy.py) → check run success/failure with line annotations + review APPROVE / REQUEST_CHANGES. A blocked run pauses at a LangGraph interrupt; an authorised reviewer can override with a mandatory reason (stored in Cosmos DB).

| Condition | Decision |
|---|---|
| Any critical/major vulnerability, bug or error | **BLOCK** (failure, REQUEST_CHANGES) |
| Only minor findings or code smells | **APPROVE** with warnings |
| No findings | **APPROVE** |
| Scan failed, timed out or report validation failed | **BLOCK** (fail closed) |
| Reviewer override | **APPROVE** (recorded) |

## 2. Results on the seeded repository

| Metric | Target | Result |
|---|---|---|
| Recall (all seeded defects) | ≥ 80 % (vulns ≥ 90 %) | **100 %** (25/25; vulns 10/10) |
| Precision (final report) | ≥ 80 % | **100 %** (0 FP; scanner stage 86.2 % → validator removed 4 FPs) |
| Report validity | 100 % | **100 %** (9/9 mechanical checks pass) |
| PR decision accuracy | 100 % on 10 PRs | **10/10** (incl. prompt-injection PR) |
| PR gate latency | < 5 min | < 1 s per PR offline (LLM adds model latency) |

Measured in offline deterministic mode; see [docs/EVALUATION.md](docs/EVALUATION.md) for the method, caveats and how to run the LLM/RAG experiments.

## 3. Web dashboard

Open the orchestrator URL in a browser (`http://localhost:8080/` locally, `https://<orchestrator-fqdn>/` in Azure) and enter the API key. Pages: Dashboard, New scan (full or PR), live pipeline view with report links and human override, Reports, Pull requests, Agents (live health and A2A skills of all services), Memory (feedback and overrides) and Evaluation.

## 3b. Quick start (offline, 2 minutes)

Runs everything in one process with no Azure account: deterministic analysers, local JSON memory, local report storage, keyword RAG and GitHub dry-run.

```bash
python -m venv .venv && source .venv/bin/activate      # Python 3.11+
pip install -r requirements.txt
python -m rag.ingest --local                           # knowledge index (67 chunks)
pytest                                                 # 33 tests: unit → end to end
python -m services.orchestrator.cli scan evaluation/seeded_repo
python -m evaluation.evaluate          # precision / recall / F1
python -m evaluation.evaluate_prs      # 10-PR approve/block accuracy
```
Reports land in `.data/reports/<scan_id>/report.{html,pdf,json}`.

Simulate a PR, then override the block:
```bash
python -m services.orchestrator.cli scan evaluation/seeded_repo --mode pr --changed app/services/session.py --scan-id pr-demo
python -m services.orchestrator.cli override pr-demo --reviewer lead --reason "Accepted for hotfix SEC-1"
cat .data/github_dryrun.jsonl          # the check runs and reviews that would be posted
```
Memory in action (false-positive suppression and new/existing tagging):
```bash
python -m services.orchestrator.cli feedback evaluation/seeded_repo <fingerprint> false_positive --user alice --reason "test data"
python -m services.orchestrator.cli scan evaluation/seeded_repo     # finding moves to "Suppressed"; others are "existing"
```

## 4. Run as services (A2A + MCP over HTTP)

```bash
cp .env.example .env                    # set A2A_SHARED_SECRET and ORCHESTRATOR_API_KEY
docker compose up --build
curl -X POST localhost:8080/scans -H "X-API-Key: <key>" -H "Content-Type: application/json" \
     -d '{"repo": "/samples/seeded_repo", "mode": "full"}'
curl localhost:8080/scans/<scan_id> -H "X-API-Key: <key>"      # status, counts, signed report links
```
Nine application containers: orchestrator (the only published app port), five A2A agents, three MCP servers. The monitoring containers are listed in 4b. Every hop carries one correlation id (`scan_id`) in the logs.

To use Azure services from your laptop, fill `AOAI_ENDPOINT`, `SEARCH_ENDPOINT`, `COSMOS_ENDPOINT`, `BLOB_ACCOUNT_URL` in `.env` and `az login`: `DefaultAzureCredential` picks up your identity, no keys.

## 4b. Monitoring and logs: Prometheus + Grafana + ELK (all in containers)

`docker compose up --build -d` also starts **Prometheus** (http://localhost:9090), **Grafana** (http://localhost:3000) and **node-exporter**.
Every service exposes `GET /metrics`. Grafana is provisioned automatically, with no clicks needed:
- **Community dashboards** downloaded from grafana.com at start-up: *FastAPI Observability* (16110) for all 9 services, and *Node Exporter Full* (1860).
- **CodeGuardian AI – Pipeline Overview**, the home page: scans, PR gate decisions, findings per stage, A2A and MCP calls, LLM tokens and service health.
- **Alerts to Slack** through **Alertmanager**: container down, CPU above 80% (per service and for the host), memory, 5xx rate, failed scans and slow scans. Set `SLACK_WEBHOOK_URL` in `.env`.

**Logs: ELK stack.** **Elasticsearch**, **Filebeat** and **Kibana** (http://localhost:5601) collect every service's JSON logs. In Kibana → Discover → *CodeGuardian logs*, search `cg.scan_id : "scan-..."` to follow one scan across all containers.

Details are in [docs/MONITORING.md](docs/MONITORING.md). Ports can be changed in `.env` (`ORCHESTRATOR_PORT`, `GRAFANA_PORT`, `PROMETHEUS_PORT`).

## 5. Deploy to Azure

```bash
az login && az account set -s <subscription-id>
export CHAT_MODEL=<chat model> CHAT_VERSION=<version> EMBED_MODEL=<embedding model> EMBED_VERSION=<version>
bash infra/deploy.sh                    # RG=rg-codeguardian-dev LOC=centralindia by default
```
**Training subscription with one shared resource group and only Contributor rights?** Use [infra/deploy_shared_rg.sh](infra/deploy_shared_rg.sh) instead, as described in [infra/SHARED_RG.md](infra/SHARED_RG.md): it reuses your existing Foundry, tags and suffixes everything with your owner id, needs no role assignments, and its teardown deletes only your resources.

The script is idempotent and repeatable in a new resource group (`RG=... bash infra/deploy.sh`). It creates every resource from Phase 1, assigns least-privilege roles to one user-assigned managed identity, stores secrets in Key Vault, builds the 9 images with ACR Tasks (tagged with the git commit), deploys Container Apps (orchestrator external, all others internal), pushes the knowledge base to Azure AI Search, and adds a budget alert. Then follow [infra/github_setup.md](infra/github_setup.md). `bash infra/teardown.sh` scales to zero after the demo (`--delete` removes the resource group).

Foundry: `python infra/foundry/create_report_validator.py` creates the hosted Report Validation Agent; set `FOUNDRY_PROJECT_ENDPOINT` and `FOUNDRY_AGENT_ID` and re-run the deploy.

## 6. Repository layout

```
codeguardian-ai/
  README.md  docker-compose.yml  Makefile  .env.example  pyproject.toml  .pre-commit-config.yaml
  common/            models.py (Finding schema) config.py logging.py llm.py a2a.py mcp_runtime.py
                     memory.py storage.py gate_policy.py security.py telemetry.py
  mcp_servers/       repo_mcp/  analysis_mcp/ (normalisers/, semgrep_rules.yml, advisories.json)  github_mcp/
  rag/               data/ (OWASP, CWE, guides, org standards, fix patterns)  ingest.py retrieve.py tool.py
  services/          orchestrator/ (main.py graph.py webhook.py cli.py)  scanner_agent/  validator_agent/
                     report_agent/ (templates/, render.py)  report_validator_agent/ (checks.py foundry_client.py)
                     pr_gate_agent/          # each with agent.py, main.py (A2A server) and Dockerfile
  maf_track/         workflows.py (MAF sequential + concurrent)  pr_gate_maf.py (MAF PR Gate Agent)
  evaluation/        seeded_repo/ ground_truth.csv evaluate.py  pr_cases/ evaluate_prs.py
  infra/             deploy.sh teardown.sh github_setup.md foundry/ monitoring/workbook_queries.kql
  tests/             unit, tool, agent, workflow, integration, security, end-to-end
  docs/              ARCHITECTURE.md DESIGN_NOTE.md EVALUATION.md DEMO_SCRIPT.md architecture.svg/png sample_reports/
```

## 7. Configuration

All keys from Appendix B are in [.env.example](.env.example) with comments. Every Azure dependency is optional locally: when an endpoint is empty, the component falls back (LLM → deterministic, AI Search → BM25, Cosmos → JSON files, Blob → local folder, MCP/A2A URL → in-process call). In Azure, all are set and secrets come from Key Vault references.

## 8. Versions used

Python 3.12/3.13 · LangGraph 1.3.3 · LangChain core 1.9.4 / langchain-openai 1.8.9 · MCP Python SDK 1.30 (FastMCP; pinned `<2` because 2.x renamed FastMCP) · FastAPI 0.168 · azure-ai-agents 1.1 · Microsoft Agent Framework core 1.27 · Bandit 1.9.4 · Ruff 0.17.7 · Semgrep 1.189 · pip-audit 2.10. Pins are in [requirements/](requirements/). Semgrep pins its own `mcp` version, so it lives in `requirements/semgrep.txt` and is installed in a separate virtualenv inside the analysis-mcp image (optional locally: `pipx install semgrep==1.189.0`). Foundry and MAF evolve quickly — re-check their docs when upgrading.
