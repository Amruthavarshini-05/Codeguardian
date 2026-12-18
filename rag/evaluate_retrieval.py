"""Phase 4 checkpoint: ten test questions; a hit is the expected source in the top-k.

    python -m rag.evaluate_retrieval [--k 5]
"""
from __future__ import annotations

import argparse
import json

from .retrieve import retrieve

QUERIES = [
    ("How should SQL queries be built safely in Python?", "python", "CWE-89"),
    ("Is it safe to call os.system with a file name from the request?", "python", "CWE-78"),
    ("Where should database passwords and API keys be stored?", "python", "CWE-798"),
    ("Can I unpickle session data from a cookie?", "python", "CWE-502"),
    ("Which hash should be used to store user passwords?", "python", "CWE-327"),
    ("requests verify=False certificate", "python", "CWE-295"),
    ("dependency with a known vulnerability needs upgrade", "python", "CWE-1395"),
    ("dict get returned None and calling lower crashes", "python", "CWE-476"),
    ("file handle opened without with statement is never closed", "python", "CWE-775"),
    ("empty except block that just passes", "python", "CWE-390"),
]


def main(k: int) -> dict:
    rows, hits = [], 0
    for q, lang, cwe in QUERIES:
        res = retrieve(q, language=lang, k=k)
        hit = any(r["cwe_id"] == cwe for r in res)
        hits += hit
        rows.append({"query": q, "expected": cwe, "hit": hit,
                     "top": [f"{r['title']} [{r['source']}]" for r in res[:3]]})
    summary = {"k": k, "hits": hits, "total": len(QUERIES), "hit_rate": hits / len(QUERIES), "rows": rows}
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, default=5)
    main(ap.parse_args().k)
