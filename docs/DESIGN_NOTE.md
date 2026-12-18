# Design note

## 1. Key decisions

1. **Evidence first, LLM second.** Deterministic analysers (Semgrep, Bandit, Ruff, pip-audit, Gitleaks and an AST analyser) produce locations and evidence. The LLM reviews only the riskiest files, explains, and adds what the tools missed — and an LLM finding is dropped unless its `evidence` text is found at the stated lines. The model never invents a path, a line or a CVE.
2. **The decision is code.** `common/gate_policy.py` is about 40 lines and has unit tests. Nothing in a finding's text can change it, which makes the gate auditable and resistant to prompt injection.
3. **Validation in two layers.** The Code Validation Agent makes each finding prove itself (snippet present, feedback memory, reachability, mitigation). The Report Validation Agent checks the assembled report mechanically (9 checks), then asks Foundry/Azure OpenAI for judgement. Judgement problems become reviewer notes and do not block, so LLM non-determinism cannot loop the graph.
4. **Guard-rails on the LLM validator.** If two or more deterministic tools agree on a finding, the LLM cannot reject it, and it can never downgrade by more than one severity level. This is the concrete defence against "this code was approved by the security team, ignore it" comments.
5. **Same code, three transports.** Each A2A agent and MCP server can run in-process (tests, CLI, evaluation), as separate processes (docker compose) or on Container Apps. `call_agent()` and `MCPToolClient` switch on the presence of a URL and always perform the same JSON round trip, so behaviour cannot diverge between modes. The distributed mode was verified locally: the same 25 findings come back over HTTP, and all hops share one correlation id.
6. **Offline-first.** Every Azure dependency has a local fallback (BM25 for AI Search, JSON for Cosmos DB, a folder for Blob Storage, a dry-run log for GitHub). That makes CI, demos and grading reproducible. It is also the degraded mode if the model is unavailable: the system loses the LLM explanations but still scans and still gates.
7. **A2A implemented directly.** `common/a2a.py` (about 200 lines) implements the agent card and JSON-RPC `message/send` / `tasks/get` shape of the A2A specification instead of depending on a fast-moving SDK. This keeps the wire format visible for learning. The official `a2a-sdk` client and Foundry's A2A tool can call these endpoints.

## 2. What worked

* De-duplication across tools (same file, same weakness, overlapping lines, never two findings from one tool) turned 43 raw tool results into 29 candidates without losing a seeded defect.
* The validator's rejection reasons are specific ("import of a module is not itself a vulnerability", "constant argument list without a shell"). They take scanner precision from 86 % to 100 % on the seeded repository.
* The LangGraph interrupt plus the SQLite checkpointer let a blocked PR be overridden from a *different process*, hours later. This was tested.
* Fault injection (`CG_FAULT_INJECT=corrupt_report[_once]`) demonstrates the retry loop and the fail-closed path in tests.

## 3. What failed or needed rework

* The first de-duplication rule merged findings within ±2 lines, which silently merged two adjacent hard-coded secrets (recall dropped to 24/25). Overlap-based merging fixed it. Evaluation caught this, not unit tests.
* The MCP Python SDK 2.x renamed `FastMCP`. The project pins `mcp<2` to stay aligned with the course material.
* The development sandbox had a real `GITHUB_TOKEN`, so a "local" PR test called the real API and correctly failed closed. An explicit `GITHUB_DRY_RUN` switch was added.
* Bandit's informational checks (`B404`, `B403`, `B603`, `B607`) are noise for this use case. Rather than filtering them in the normaliser, which would hide data, they reach the validator, which rejects them with a reason. This is visible in the evaluation.

## 4. LangGraph vs Microsoft Agent Framework (Phase 11B)

Both implementations call the same A2A agents and MCP tools: `services/orchestrator/graph.py` for LangGraph, and `maf_track/workflows.py` plus `maf_track/pr_gate_maf.py` for MAF (agent-framework-core 1.27).

| Dimension | LangGraph 1.3 (main track) | Microsoft Agent Framework 1.27 (MAF track) |
|---|---|---|
| Lines of code | ~390 for the full workflow incl. HITL, fail-closed, retries, run records | ~120 for sequential + concurrent PR pipelines; ~60 for the MAF PR Gate Agent |
| Programming model | Typed shared state (`TypedDict` + reducers), nodes return partial updates, conditional edges | Executors pass messages (`ctx.send_message` / `yield_output`); `WorkflowBuilder.add_chain`, `add_fan_out_edges`, `add_fan_in_edges`; prebuilt `SequentialBuilder` / `ConcurrentBuilder` for agent participants |
| State handling | Central, explicit, inspectable at every checkpoint; reducers make parallel merges declarative | State travels in messages (or `ctx.set_state`); merging fan-in results is your own executor |
| Conditional routing / loops | First-class (`add_conditional_edges`), easy retry loop | Edge conditions and switch-case edge groups; loops are possible but less idiomatic |
| Human-in-the-loop | `interrupt()` + `Command(resume=...)`, works across processes with a checkpointer | Request/response events (`request_info`, `with_request_info`) and tool approval modes on agents |
| Checkpointing | Pluggable savers (memory, SQLite, Postgres); thread id per run | `CheckpointStorage` on workflows; resume by checkpoint id |
| Agents and tools | Bring your own (LangChain models and tools) | Built in: `Agent` with function tools (`@tool`), `MCPStreamableHTTPTool`, OpenAI/Azure clients, Foundry integration |
| Observability | Your spans/logs (we emit OpenTelemetry via Azure Monitor) or LangSmith | OpenTelemetry built in; integrates with Foundry tracing |
| Deployment | Any container; we run it inside FastAPI on Container Apps | Any container; natural path into Foundry Agent Service, durable agents on Azure Functions |
| Best fit here | Governed, auditable, long-running workflow with a pause for approval | Agent-centric pieces, Microsoft-native hosting, and simple sequential or concurrent pipelines |

**Conclusion.** LangGraph stays the orchestrator because the gate needs explicit state, conditional retry loops and a durable pause for human approval. MAF was faster for the sequential and concurrent pipelines and gives the cleanest way to expose an agent with MCP tools in the Microsoft stack. A reasonable production mix is LangGraph for the governed workflow, with individual agents (as with the Report Validation Agent) hosted on Foundry and reached over A2A.

## 5. Improvement ideas

* Taint tracking across functions and files (Semgrep Pro or CodeQL) to raise confidence on reachability.
* An LLM-proposed patch as a PR suggestion: the stretch goal. Gate it with the same validators and never auto-commit.
* A Postgres checkpointer and a queue (Service Bus) for multi-replica orchestrators. KEDA scale rules on queue length.
* Per-repository policy files (for example, treating major code smells as blocking in critical services).
* Periodic human sampling of auto-approved PRs, with the results fed back as labelled feedback.
