"""Regenerates evaluation/ground_truth.csv by locating each seeded defect's unique snippet,
so line numbers stay correct if the seeded repository is edited. The scanner never reads
this file."""
from __future__ import annotations

import csv
from pathlib import Path

HERE = Path(__file__).parent
REPO = HERE / "seeded_repo"

SEEDS = [
    # id, file, unique snippet, category, severity, cwe, description
    ("GT-01", "app/db/users.py", "WHERE name = '%s'\" % name", "vulnerability", "critical", "CWE-89", "SQL injection via % formatting"),
    ("GT-02", "app/db/users.py", "query = f\"SELECT id, name FROM users", "vulnerability", "critical", "CWE-89", "SQL injection via f-string in variable"),
    ("GT-03", "app/db/orders.py", "sql = \"SELECT * FROM orders", "vulnerability", "critical", "CWE-89", "SQL injection via concatenation"),
    ("GT-04", "app/services/backup.py", "os.system(\"pg_dump", "vulnerability", "critical", "CWE-78", "Command injection via os.system"),
    ("GT-05", "app/services/backup.py", "shell=True", "vulnerability", "critical", "CWE-78", "Command injection via shell=True"),
    ("GT-06", "app/config.py", "AWS_ACCESS_KEY_ID =", "vulnerability", "critical", "CWE-798", "Hard-coded AWS access key"),
    ("GT-07", "app/config.py", "DB_PASSWORD =", "vulnerability", "critical", "CWE-798", "Hard-coded database password"),
    ("GT-08", "app/services/session.py", "pickle.loads(", "vulnerability", "major", "CWE-502", "Insecure deserialisation"),
    ("GT-09", "app/services/session.py", "hashlib.md5(", "vulnerability", "major", "CWE-327", "Weak password hashing"),
    ("GT-10", "requirements.txt", "PyYAML==5.3.1", "vulnerability", "major", "CWE-1395", "Vulnerable dependency"),
    ("GT-11", "app/utils/helpers.py", "payload.get(\"email\").strip()", "bug", "major", "CWE-476", "None dereference on dict.get"),
    ("GT-12", "app/utils/helpers.py", "int(match.group(1))", "bug", "major", "CWE-476", "None dereference on re.search"),
    ("GT-13", "app/utils/helpers.py", "range(len(prices) + 1)", "bug", "major", "CWE-193", "Off-by-one loop"),
    ("GT-14", "app/utils/helpers.py", "handle = open(path)", "bug", "major", "CWE-775", "File handle leak"),
    ("GT-15", "app/db/orders.py", "out = open(path, \"w\")", "bug", "major", "CWE-775", "File handle leak"),
    ("GT-16", "app/reporting/legacy.py", "import json", "code_smell", "info", "CWE-1164", "Unused import"),
    ("GT-17", "app/reporting/legacy.py", "def build_monthly_summary", "code_smell", "info", "", "Long function"),
    ("GT-18", "app/reporting/legacy.py", "def create_invoice", "code_smell", "info", "CWE-1064", "Too many parameters"),
    ("GT-19", "app/reporting/legacy.py", "def classify_customer", "code_smell", "info", "CWE-1121", "High complexity"),
    ("GT-20", "app/reporting/legacy.py", "if season in product", "code_smell", "info", "CWE-1124", "Deep nesting"),
    ("GT-21", "app/reporting/legacy.py", "print(\"computed total\")", "code_smell", "info", "CWE-561", "Dead code"),
    ("GT-22", "app/reporting/legacy.py", "def format_amount", "code_smell", "info", "CWE-1041", "Duplicated code"),
    ("GT-23", "app/reporting/legacy.py", "except Exception:", "code_smell", "minor", "CWE-390", "Swallowed exception"),
    ("GT-24", "app/reporting/legacy.py", "global _cache", "code_smell", "info", "CWE-1108", "Mutable global state"),
    ("GT-25", "app/reporting/legacy.py", "def calcTotal", "code_smell", "info", "", "Poor naming"),
]


def build() -> list[dict]:
    rows = []
    for gid, rel, snippet, cat, sev, cwe, desc in SEEDS:
        lines = (REPO / rel).read_text().splitlines()
        hits = [i for i, ln in enumerate(lines, 1) if snippet in ln]
        if len(hits) != 1:
            raise SystemExit(f"{gid}: snippet found {len(hits)} times in {rel}")
        rows.append({"id": gid, "file": rel, "line": hits[0], "category": cat, "severity": sev, "cwe": cwe,
                     "description": desc})
    return rows


if __name__ == "__main__":
    rows = build()
    with (HERE / "ground_truth.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {len(rows)} seeded defects")
