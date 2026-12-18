# 20-minute demo script (Phase 14)

Prepare: the system is deployed (`infra/deploy.sh`), the GitHub App is installed on a test repository that contains the seeded code, branch protection is on, and two branches are ready: `feat/sqli` (adds the PR-02 change) and `docs/readme`. Open tabs: GitHub PR list, Azure portal resource group, Log Analytics, Foundry portal.

```bash
export CG=https://<orchestrator-fqdn>  KEY=$(az keyvault secret show --vault-name <kv> -n orchestrator-api-key --query value -o tsv)
```

| Time | Segment | What to show / say |
|---|---|---|
| 0:00–3:00 | **Architecture** | `docs/architecture.png`. Explain one orchestrator, five A2A agents, three MCP servers, and why the gate decision is code. Show the resource group and the 9 Container Apps (only the orchestrator has external ingress). |
| 3:00–7:00 | **(1) Full scan + report** | `curl -X POST $CG/scans -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{"repo":"https://github.com/<you>/<seeded-repo>","ref":"main"}'`, then poll `GET /scans/<id>`. Open the HTML report: executive summary, top risky files, one finding with evidence, CWE/OWASP and sources, the masked secret, and the validation record. Download the PDF. |
| 7:00–10:00 | **(2) Blocked PR** | Open a PR from `feat/sqli`. Show the check in progress, then failed, with an annotation on the line, a REQUEST_CHANGES review and the merge button disabled by branch protection. Point out that the prompt-injection comment in the file was ignored and listed in the report. |
| 10:00–12:00 | **(3) Approved PR + override** | Open the `docs/readme` PR: check succeeds and the review approves. Override the blocked PR: `curl -X POST $CG/scans/<id>/override ... -d '{"reviewer":"<you>","reason":"Demo: accepted risk SEC-1"}'`, then show the check turn green and the override record in Cosmos DB `overrides`. |
| 12:00–14:30 | **(4) Memory** | Mark one finding as a false positive: `curl -X POST $CG/feedback ... -d '{"repo":"<url>","fingerprint":"<fp>","decision":"false_positive","user":"<you>","reason":"test fixture"}'`. Re-scan and show the finding under "Suppressed" with who and when, and the other findings tagged "existing". |
| 14:30–17:00 | **(5) A2A trace** | Log Analytics: the A2A trace query in `infra/monitoring/workbook_queries.kql` with the scan id shows every hop across containers. Show one agent card: `/.well-known/agent-card.json`. Show the Foundry portal run of the report-validator agent. |
| 17:00–19:00 | **(6) Metrics and cost** | Workbook: scans per day, average duration, block rate, validator rejection rate, tokens per scan; budget alert. Evaluation sheet: 100 % / 100 % on the seeded repository, 10/10 PR decisions, plus your Azure OpenAI experiment rows. |
| 19:00–20:00 | **Wrap-up** | LangGraph vs MAF (one slide from `docs/DESIGN_NOTE.md`), limitations, next steps. Then `bash infra/teardown.sh`. |

Offline fallback (no network): run the same story with `python -m services.orchestrator.cli ...` (README §3) and open `.data/reports/...` and `.data/github_dryrun.jsonl`.
