"""Generates docs/architecture.svg (and a PNG via rsvg-convert if available).

    python docs/make_architecture_diagram.py
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from xml.sax.saxutils import escape

W, H = 1600, 980
C = {
    "orch": ("#0f2f57", "#ffffff", "#c9d8ee"), "agent": ("#e6f4f1", "#0b4f44", "#2f6f63"),
    "mcp": ("#efeafb", "#3d2a7a", "#5b4a94"), "azure": ("#eaf2fb", "#0f3d73", "#3f5f86"),
    "ext": ("#f3f4f6", "#1f2937", "#4b5563"), "infra": ("#fff7e6", "#6b4500", "#7a5b1f"),
}
out: list[str] = []


def text(x, y, s, size=12, weight=400, fill="#1f2937", anchor="start", italic=False):
    st = ' font-style="italic"' if italic else ""
    out.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
               f'text-anchor="{anchor}"{st}>{escape(s)}</text>')


def box(x, y, w, h, kind, title, lines=(), title_size=14, r=10, sub=None):
    bg, tc, lc = C[kind]
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{bg}" '
               f'stroke="{tc if kind != "orch" else "#0a2342"}" stroke-opacity="0.35"/>')
    text(x + 14, y + 24, title, title_size, 700, tc)
    yy = y + 24
    if sub:
        text(x + 14, y + 41, sub, 11.5, 600, lc)
        yy += 17
    for i, ln in enumerate(lines):
        text(x + 14, yy + 19 + i * 16, ln, 11.5, 400, lc)


def pill(x, y, w, label, fill="#1d4f8f", fg="#ffffff", h=34, dashed=False):
    d = ' stroke-dasharray="4 3"' if dashed else ""
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="17" fill="{fill}" stroke="#9fb8dc"{d}/>')
    text(x + w / 2, y + h / 2 + 4.5, label, 12, 600, fg, "middle")


def arrow(x1, y1, x2, y2, color="#4b5563", dashed=False, width=1.6):
    d = ' stroke-dasharray="6 4"' if dashed else ""
    out.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{width}"{d} '
               f'marker-end="url(#ah)"/>')


def path(d, color="#4b5563", dashed=False, marker=True):
    da = ' stroke-dasharray="6 4"' if dashed else ""
    m = ' marker-end="url(#ah)"' if marker else ""
    out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="1.6"{da}{m}/>')


out.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
           'font-family="Inter, Segoe UI, Helvetica, Arial, sans-serif">')
out.append('<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
           'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#4b5563"/></marker></defs>')
out.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
text(40, 30, "CodeGuardian AI — solution architecture on Microsoft Azure", 20, 700, "#0f2f57")

# ---- external actors
box(70, 48, 300, 82, "ext", "Developer / scheduler", ["POST /scans (full repo) · GET reports", "POST /feedback (false positive, risk)"])
box(420, 48, 380, 82, "ext", "GitHub repository", ["pull_request opened / synchronize / reopened",
                                                     "branch protection requires check 'CodeGuardian AI'"])
box(850, 48, 250, 82, "ext", "Reviewer (human-in-the-loop)", ["override a blocked PR with reason", "audited in Cosmos DB"])

# ---- container apps environment
out.append('<rect x="40" y="150" width="1090" height="740" rx="14" fill="#fbfcfe" stroke="#9aa9bd" stroke-dasharray="7 5"/>')
text(1115, 880, "Azure Container Apps environment · cae-codeguardian · images from ACR", 12.5, 600, "#5b6675", "end")

# orchestrator
out.append('<rect x="70" y="180" width="1030" height="208" rx="12" fill="#0f2f57"/>')
text(88, 206, "Orchestrator Agent", 16, 700, "#ffffff")
text(250, 206, "FastAPI + LangGraph StateGraph · external ingress (only public endpoint)", 12, 500, "#c9d8ee")
text(1085, 206, "checkpointer: SQLite on Azure Files (pause / resume)", 11.5, 500, "#c9d8ee", "end")
nodes = ["prepare_repo", "scan × N", "validate_findings", "build_report", "validate_report", "decide_pr", "publish"]
xs = [88, 228, 368, 508, 648, 788, 928]
for x, n in zip(xs, nodes):
    pill(x, 226, 124, n, "#1d4f8f" if n != "scan × N" else "#2a6cb8")
for a, b in zip(xs[:-1], xs[1:]):
    out.append(f'<line x1="{a + 124}" y1="243" x2="{b - 2}" y2="243" stroke="#c9d8ee" stroke-width="1.6" marker-end="url(#ahw)"/>')
out.insert(2, '<defs><marker id="ahw" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" '
              'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#c9d8ee"/></marker></defs>')
out.append('<path d="M710,260 C710,300 570,300 570,262" fill="none" stroke="#f3c969" stroke-width="1.6" marker-end="url(#ahy)"/>')
out.insert(2, '<defs><marker id="ahy" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" '
              'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#f3c969"/></marker></defs>')
text(640, 312, "defects → rebuild (max 2)", 11, 600, "#f3c969", "middle")
pill(788, 300, 124, "fail → BLOCK", "#7a1f1f", "#ffffff", 30)
out.append('<line x1="772" y1="252" x2="830" y2="298" stroke="#e7a3a3" stroke-width="1.4" stroke-dasharray="4 3" marker-end="url(#ahw)"/>')
pill(928, 300, 124, "human_review ⏸", "#5a3d8a", "#ffffff", 30)
out.append('<line x1="990" y1="260" x2="990" y2="298" stroke="#c9d8ee" stroke-width="1.4" marker-end="url(#ahw)"/>')
text(88, 288, "fan-out per file group (Send);", 11, 500, "#c9d8ee")
text(88, 303, "reducer merges candidate findings", 11, 500, "#c9d8ee")
text(88, 352, "API  POST /scans · GET /scans/{id} · POST /scans/{id}/override · POST /feedback · GET /reports/{id} (signed) · "
     "POST /webhooks/github (HMAC verified, de-duplicated)", 11.5, 500, "#ffffff")
text(88, 372, "Deterministic gate policy in code · global time budget · retries · fail closed on any error or timeout", 11.5, 500, "#9fc1ea")

# A2A bus
out.append('<rect x="70" y="400" width="1030" height="22" rx="6" fill="#d7ece8"/>')
text(585, 415, "A2A · JSON-RPC message/send · agent cards at /.well-known/agent-card.json · signed short-lived service tokens · one correlation id",
     11.5, 600, "#0b4f44", "middle")
arrow(585, 388, 585, 399)
agents = [
    ("Repo Scanner Agent", "scan_files · scan_diff", ["Plan: rank risky files", "Act: static tools via MCP +", "LLM review of top files", "Reflect: evidence check,", "dedupe, RAG citations"]),
    ("Code Validation Agent", "validate_findings", ["Snippet must exist at lines", "Memory: suppress accepted", "false positives", "LLM verdict + guard-rails", "(cannot overrule 2 tools)"]),
    ("Report Generator Agent", "build_report · render_report", ["Group, order, explain", "new / existing / fixed", "Mask secrets", "HTML · PDF · JSON", "Repairs reported defects"]),
    ("Report Validation Agent", "validate_report", ["9 mechanical checks in code:", "paths, lines, evidence,", "counts, ids, CVEs, masking", "Judgement: Foundry-hosted", "agent (or Azure OpenAI)"]),
    ("PR Gate Agent", "decide_pr · publish_result", ["Policy in code (sec. 4.4):", "critical/major vuln, bug,", "error → BLOCK", "Check run + annotations", "Review: approve / block"]),
]
for i, (t, sk, lines) in enumerate(agents):
    x = 70 + i * 210
    arrow(x + 95, 422, x + 95, 436, "#2f6f63")
    box(x, 438, 190, 150, "agent", t, lines, 13, sub=sk)

# MCP bus
out.append('<rect x="70" y="604" width="1030" height="22" rx="6" fill="#e6def8"/>')
text(585, 619, "MCP · streamable HTTP at /mcp · tools return normalised Finding JSON · internal ingress only", 11.5, 600, "#3d2a7a", "middle")
for i in range(5):
    arrow(70 + i * 210 + 95, 588, 70 + i * 210 + 95, 603, "#5b4a94")
mcps = [
    ("repo-mcp", ["clone_repo · file_inventory · list_files", "read_file · read_lines · search_code", "get_file_hash · sandbox + path-traversal guard",
                  "read-only; repository code never executed"]),
    ("analysis-mcp", ["run_semgrep · run_bandit · run_linter (ruff)", "run_dependency_audit (pip-audit)", "run_secret_scan (gitleaks) · run_builtin_rules",
                      "deterministic evidence, no LLM"]),
    ("github-mcp", ["get_pr_files · get_pr_diff", "create_check_run · update_check_run", "submit_review · post_comment",
                    "GitHub App token, separate write scope"]),
]
for i, (t, lines) in enumerate(mcps):
    x = 70 + i * 350
    arrow(x + 165, 626, x + 165, 640, "#5b4a94")
    box(x, 642, 330, 118, "mcp", t, lines, 13.5)

# shared infra row
box(70, 776, 500, 92, "infra", "Shared volumes (Azure Files)", ["/work: sandboxed clones shared by repo-mcp and analysis-mcp",
                                                                   "/data: orchestrator LangGraph checkpoints",
                                                                   "Memory and reports live in Cosmos DB and Blob Storage"], 13)
box(590, 776, 510, 92, "infra", "Identity and network", ["One user-assigned managed identity: Entra ID to every Azure service",
                                                         "Secrets as Key Vault references; nothing in code or images",
                                                         "Internal ingress for 8 apps; scale 1–5 replicas on HTTP concurrency"], 13)

# github-mcp -> GitHub (dashed) and webhook
path("M1100,700 L1118,700 L1118,140 L700,140 L700,132", "#6b7280", dashed=True)
out.append('<text transform="translate(1112,520) rotate(-90)" font-size="11" font-weight="600" fill="#6b7280" text-anchor="middle">GitHub Checks / Reviews API</text>')
arrow(560, 131, 560, 178, "#1f2937")
text(566, 168, "signed webhook", 11, 600, "#1f2937")
arrow(220, 131, 220, 178, "#1f2937")
text(226, 168, "HTTPS + API key", 11, 600, "#1f2937")
arrow(975, 131, 975, 178, "#1f2937")
text(981, 168, "override → resume", 11, 600, "#1f2937")

# ---- azure services column
svcs = [
    ("Azure OpenAI", ["deployment 'chat': reasoning, validation", "deployment 'embed': RAG embeddings"]),
    ("Azure AI Search", ["cg-knowledge: OWASP, CWE, guides, org rules", "hybrid search (keyword + vector), top-k 5"]),
    ("Azure Cosmos DB (NoSQL)", ["findings · feedback · runs · overrides", "deliveries (webhook de-dup), key = repo"]),
    ("Azure Blob Storage", ["reports/{scan_id}/report.html|pdf|json", "served via signed orchestrator links"]),
    ("Foundry Agent Service", ["hosted report-validator agent", "agent as a service (Phase 11A)"]),
    ("Azure Key Vault", ["webhook, A2A, API key, GitHub App key", "read by managed identity only"]),
    ("Azure Container Registry", ["9 images, tagged with git commit", "pulled with AcrPull identity"]),
    ("Application Insights + Log Analytics", ["traces, tokens, findings, block rate", "latency dashboard (KQL workbook)"]),
]
for i, (t, lines) in enumerate(svcs):
    y = 150 + i * 92
    box(1180, y, 380, 80, "azure", t, lines, 13)
    out.append(f'<line x1="1150" y1="{y + 40}" x2="1178" y2="{y + 40}" stroke="#3f5f86" stroke-width="1.4" marker-end="url(#ah)"/>')
out.append('<line x1="1150" y1="190" x2="1150" y2="834" stroke="#3f5f86" stroke-width="2"/>')
out.append('<line x1="1131" y1="230" x2="1150" y2="230" stroke="#3f5f86" stroke-width="2"/>')
out.append('<text transform="translate(1143,560) rotate(-90)" font-size="11.5" font-weight="700" fill="#3f5f86" '
           'text-anchor="middle">Entra ID · managed identity · no keys</text>')

# legend
lx, ly = 70, 918
for label, kind in [("Orchestrator", "orch"), ("A2A agent", "agent"), ("MCP server", "mcp"), ("Azure service", "azure"),
                    ("External", "ext"), ("Shared infrastructure", "infra")]:
    bg = C[kind][0]
    out.append(f'<rect x="{lx}" y="{ly}" width="16" height="16" rx="4" fill="{bg}" stroke="#6b7280" stroke-opacity="0.4"/>')
    text(lx + 22, ly + 12.5, label, 12, 500, "#374151")
    lx += 30 + len(label) * 7.2
text(lx + 20, ly + 12.5, "Solid arrows: requests (A2A / MCP / HTTPS) · dashed: GitHub API writes · ⏸ = LangGraph interrupt",
     12, 500, "#374151")
out.append("</svg>")

here = Path(__file__).parent
svg = here / "architecture.svg"
svg.write_text("\n".join(out))
if shutil.which("rsvg-convert"):
    subprocess.run(["rsvg-convert", "-w", str(W * 2), str(svg), "-o", str(here / "architecture.png")], check=True)
print("wrote", svg)
