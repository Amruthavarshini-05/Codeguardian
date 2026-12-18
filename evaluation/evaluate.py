"""Section 8 / Phase 13: precision, recall and F1 against the seeded ground truth.

    python -m evaluation.evaluate --label baseline
    PROMPT_VERSION=v1 python -m evaluation.evaluate --label prompt-v1      # needs Azure OpenAI
    CG_USE_RAG=false  python -m evaluation.evaluate --label no-rag

Reports two stages so the effect of the Code Validation Agent is visible:
  * "scanner"   - candidate findings before validation (Phase 5 baseline)
  * "validated" - findings in the final report (after Phase 6)
A finding matches a seeded defect when file and category agree and the seeded line lies within
the finding's line range (+/-2). Precision = true findings / reported findings.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import tempfile
import time
import uuid
from pathlib import Path

HERE = Path(__file__).parent
TOL = 2


def load_truth() -> list[dict]:
    with (HERE / "ground_truth.csv").open() as fh:
        return [{**r, "line": int(r["line"])} for r in csv.DictReader(fh)]


def matches(f: dict, t: dict) -> bool:
    return (f["file_path"] == t["file"] and f["category"] == t["category"]
            and f["start_line"] - TOL <= t["line"] <= f["end_line"] + TOL)


def score(findings: list[dict], truth: list[dict]) -> dict:
    tp_findings = [f for f in findings if any(matches(f, t) for t in truth)]
    found = [t for t in truth if any(matches(f, t) for f in findings)]
    sev_ok = sum(1 for t in found if any(matches(f, t) and f["severity"] == t["severity"] for f in findings))
    p = len(tp_findings) / len(findings) if findings else 1.0
    r = len(found) / len(truth) if truth else 1.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    per_cat = {}
    for cat in sorted({t["category"] for t in truth}):
        tc = [t for t in truth if t["category"] == cat]
        fc = [f for f in findings if f["category"] == cat]
        per_cat[cat] = {"seeded": len(tc), "found": sum(1 for t in tc if any(matches(f, t) for f in fc)),
                        "reported": len(fc), "true": sum(1 for f in fc if any(matches(f, t) for t in tc))}
    return {"reported": len(findings), "true_findings": len(tp_findings), "false_positives": len(findings) - len(tp_findings),
            "seeded": len(truth), "seeded_found": len(found), "precision": round(p, 3), "recall": round(r, 3),
            "f1": round(f1, 3), "severity_agreement": round(sev_ok / len(found), 3) if found else 0.0,
            "per_category": per_cat, "missed": [t["id"] + " " + t["description"] for t in truth if t not in found],
            "false_positive_list": [f"{f['file_path']}:{f['start_line']} {f['title']} ({f.get('rule_id')})"
                                    for f in findings if f not in tp_findings]}


def run(label: str) -> dict:
    # reproducible ground truth: bundled advisory snapshot unless DEP_AUDIT_MODE=auto is set explicitly
    os.environ.setdefault("DEP_AUDIT_MODE", "snapshot")
    os.environ.setdefault("CG_DATA_DIR", tempfile.mkdtemp(prefix="cg-eval-"))
    os.environ.setdefault("CG_WORKSPACE", tempfile.mkdtemp(prefix="cg-work-"))
    from common.config import get_settings
    from services.orchestrator.graph import run_scan

    truth = load_truth()
    t0 = time.time()
    st = run_scan(f"eval-{uuid.uuid4().hex[:8]}", {"repo": str(HERE / "seeded_repo"), "mode": "full"})
    duration = time.time() - t0
    report = st["report_draft"]
    s = get_settings()
    result = {
        "label": label, "llm": s.llm_enabled, "prompt_version": s.prompt_version, "rag": s.use_rag,
        "rag_top_k": s.rag_top_k, "duration_seconds": round(duration, 2), "status": st.get("status"),
        "scanner": score(st["candidate_findings"], truth),
        "validated": score(report["findings"], truth),
        "rejected_by_validator": len(st.get("rejected", [])),
        "report_validity": {"status": st.get("report_status"),
                            "checks": {c["name"]: c["passed"] for c in st["report_validation"]["checks"]}},
        "injection_attempts_detected": len(report["scope"]["prompt_injection_attempts"]),
    }
    out = HERE / "results"
    out.mkdir(exist_ok=True)
    (out / f"eval_{label}.json").write_text(json.dumps(result, indent=2))
    return result


def print_table(r: dict) -> None:
    print(f"\n=== {r['label']}  (llm={r['llm']}, prompt={r['prompt_version']}, rag={r['rag']}, k={r['rag_top_k']}) ===")
    print(f"{'stage':<10} {'reported':>8} {'TP':>4} {'FP':>4} {'found':>8} {'precision':>9} {'recall':>7} {'F1':>6}")
    for stage in ("scanner", "validated"):
        x = r[stage]
        print(f"{stage:<10} {x['reported']:>8} {x['true_findings']:>4} {x['false_positives']:>4} "
              f"{x['seeded_found']:>4}/{x['seeded']:<3} {x['precision']:>9.1%} {x['recall']:>7.1%} {x['f1']:>6.3f}")
    print("per category (validated):", json.dumps(r["validated"]["per_category"]))
    print("severity agreement:", r["validated"]["severity_agreement"], "| report:", r["report_validity"]["status"],
          "| validator rejected:", r["rejected_by_validator"], "| duration:", r["duration_seconds"], "s")
    if r["validated"]["missed"]:
        print("missed:", r["validated"]["missed"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="baseline")
    print_table(run(ap.parse_args().label))
