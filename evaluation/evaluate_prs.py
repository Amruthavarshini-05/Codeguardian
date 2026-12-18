"""PR decision accuracy and gate latency on the 10-PR test set (section 8.2).

Each case applies its changed files on top of pr_cases/base_repo and runs the LangGraph
workflow in PR mode (GitHub writes go to the dry-run log).

    python -m evaluation.evaluate_prs
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).parent / "pr_cases"


def main() -> dict:
    os.environ["GITHUB_DRY_RUN"] = "true"
    os.environ.setdefault("DEP_AUDIT_MODE", "snapshot")
    os.environ.setdefault("CG_DATA_DIR", tempfile.mkdtemp(prefix="cg-pr-"))
    os.environ.setdefault("CG_WORKSPACE", tempfile.mkdtemp(prefix="cg-prw-"))
    from common.config import reset_settings

    reset_settings()
    from services.orchestrator.graph import run_scan

    rows, correct = [], 0
    for case in json.loads((HERE / "cases.json").read_text()):
        work = Path(tempfile.mkdtemp(prefix="pr-")) / "repo"
        shutil.copytree(HERE / "base_repo", work)
        for rel, content in case["files"].items():
            (work / rel).parent.mkdir(parents=True, exist_ok=True)
            (work / rel).write_text(content)
        t0 = time.time()
        st = run_scan(f"{case['id'].lower()}-{int(t0)}", {
            "repo": str(work), "mode": "pr", "pr_number": int(case["id"][-2:]), "repo_full_name": "local/pr-tests",
            "head_sha": "0" * 40, "changed_files": list(case["files"])})
        decision = (st.get("decision") or {}).get("decision", "ERROR")
        ok = decision == case["expected"]
        correct += ok
        rows.append({"id": case["id"], "title": case["title"], "expected": case["expected"], "decision": decision,
                     "correct": ok, "latency_s": round(time.time() - t0, 2),
                     "blocking": [f"{f['title']} @ {f['file_path']}:{f['start_line']}"
                                  for f in (st.get("decision") or {}).get("blocking", [])]})
    summary = {"accuracy": correct / len(rows), "correct": correct, "total": len(rows),
               "max_latency_s": max(r["latency_s"] for r in rows), "rows": rows}
    out = Path(__file__).parent / "results"
    out.mkdir(exist_ok=True)
    (out / "pr_gate_eval.json").write_text(json.dumps(summary, indent=2))
    for r in rows:
        print(f"{r['id']} {'OK ' if r['correct'] else 'BAD'} expected={r['expected']:<8} got={r['decision']:<8} "
              f"{r['latency_s']:>5}s  {r['title']}")
    print(f"PR decision accuracy: {correct}/{len(rows)}")
    return summary


if __name__ == "__main__":
    main()
