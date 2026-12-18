"""Deterministic renderers: report JSON -> HTML (Jinja2, autoescaped) and PDF (ReportLab)."""
from __future__ import annotations

import io
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

TEMPLATES = Path(__file__).parent / "templates"
_env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))
SEV_COLOURS = {"critical": "#b42318", "major": "#c4540c", "minor": "#a37a00", "info": "#3b6e9e"}


def render_html(report: dict) -> str:
    return _env.get_template("report.html.j2").render(
        r=report, es=report["executive_summary"], scope=report["scope"], ov=report["overview"],
        ds=report["dependencies_and_secrets"], rec=report["recommendations"], vr=report.get("validation_record"))


def render_pdf(report: dict) -> bytes:
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9.5, leading=13, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=body, fontSize=8.5, textColor=colors.HexColor("#5b6675"))
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=16, textColor=colors.HexColor("#132a4a"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12.5, textColor=colors.HexColor("#1f4e8c"),
                        spaceBefore=10)
    code = ParagraphStyle("code", parent=body, fontName="Courier", fontSize=8, leading=10,
                          backColor=colors.HexColor("#f1f4f9"))
    es, ov = report["executive_summary"], report["overview"]
    p = lambda t, st=body: Paragraph(escape(str(t)), st)  # noqa: E731

    def table(rows: list[list], widths: list[float] | None = None) -> Table:
        t = Table([[p(c, small) if not isinstance(c, Paragraph) else c for c in r] for r in rows],
                  colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f4f9")),
                               ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d5dbe5")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    story = [Paragraph("CodeGuardian AI - code review and security report", h1),
             p(f"{es['repository']} | {es['branch']} @ {(es.get('commit') or '')[:12]} | {es['mode'].upper()} scan | "
               f"{es['scan_date']}", small), Spacer(1, 6),
             Paragraph("1. Executive summary", h2),
             table([["Overall risk", "Total", "Critical", "Major", "Minor", "Info", "PR gate"],
                    [es["overall_risk"], es["counts"]["total"], *[es["counts"]["by_severity"][s] for s in
                                                                  ("critical", "major", "minor", "info")],
                     (es.get("gate_result") or {}).get("decision", "n/a")]]),
             Spacer(1, 4), p(f"Model: {es['model']}", small), p(f"Tools: {', '.join(es['tools'])}", small),
             Paragraph("2. Scope and method", h2),
             p(f"{len(report['scope']['files_scanned'])} files scanned, {len(report['scope']['files_skipped'])} skipped; "
               f"{len(report['scope']['prompt_injection_attempts'])} prompt-injection attempt(s) detected and ignored."),
             Paragraph("3. Findings overview", h2),
             table([["Category", "critical", "major", "minor", "info"]] +
                   [[r["category"], r["critical"], r["major"], r["minor"], r["info"]] for r in ov["matrix"]]),
             Spacer(1, 4),
             table([["Top risky file", "Risk score", "Findings"]] +
                   [[f["file"], f["risk_score"], f["findings"]] for f in ov["top_risky_files"]], [110 * mm, 30 * mm, 30 * mm]),
             p(f"Change since last scan: {ov['change']['new']} new, {ov['change']['existing']} existing, "
               f"{ov['change']['fixed']} fixed.", small),
             Paragraph("4. Detailed findings", h2)]
    for f in report["findings"]:
        sev_col = SEV_COLOURS.get(f["severity"], "#333")
        block = [Paragraph(f"<b>{escape(f['id'])}: {escape(f['title'])}</b> "
                           f"<font color='{sev_col}'>[{f['severity'].upper()}]</font>", body),
                 p(f"{f['category']} | confidence {f['confidence']:.2f} | {f['file_path']} lines "
                   f"{f['start_line']}-{f['end_line']} | {f.get('cwe') or ''} {f.get('owasp') or ''} | "
                   f"{f['change_status']}", small),
                 Preformatted(f["evidence"][:800], code),
                 p(f"Explanation: {f['explanation']}"), p(f"Fix: {f['suggested_fix']}"),
                 p(f"Detected by {f['tool']}; sources: {'; '.join(f.get('references', [])[:3])}", small),
                 Spacer(1, 6)]
        story.append(KeepTogether(block))
    if not report["findings"]:
        story.append(p("No findings."))
    story += [Paragraph("5. Suppressed findings", h2)]
    story += [table([["Finding", "Decision", "By", "When"]] +
                    [[s["title"], s["decision"], s["user"], s["timestamp"]] for s in report["suppressed"]])] \
        if report["suppressed"] else [p("None.", small)]
    ds = report["dependencies_and_secrets"]
    story += [Paragraph("6. Dependency and secret scan", h2),
              *[p(f"{v['id']} {v['title']} ({', '.join(v['advisories'])}): {v['fix']}") for v in ds["vulnerable_packages"]],
              *[p(f"{s['id']} secret at {s['file_path']}:{s['line']} -> {s['masked']}") for s in ds["secrets"]],
              Paragraph("7. Code quality", h2),
              p(f"{report['code_quality']['code_smells']} code smell(s): " +
                ", ".join(f"{k} ({v})" for k, v in report["code_quality"]["by_kind"].items())),
              Paragraph("8. Recommendations", h2)]
    rec = report["recommendations"]
    story += [p(f"Fix first: {', '.join(rec['fix_first']) or 'none'}"), p(f"Fix next: {', '.join(rec['fix_next']) or 'none'}"),
              p(f"Backlog: {', '.join(rec['backlog']) or 'none'}"), Paragraph("9. Validation record", h2)]
    vr = report.get("validation_record")
    if vr:
        story += [p(f"Result: {vr['status']} (engine {vr['engine']}, attempts {vr['attempts']})"),
                  table([["Check", "Result", "Detail"]] + [[c["name"], "pass" if c["passed"] else "fail", c["detail"]]
                                                          for c in vr["checks"]], [45 * mm, 20 * mm, 105 * mm])]
    story += [Paragraph("Appendix", h2), *[p(f"- {x}", small) for x in report["appendix"]["limitations"]]]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                      bottomMargin=16 * mm, title="CodeGuardian AI report").build(story)
    return buf.getvalue()
