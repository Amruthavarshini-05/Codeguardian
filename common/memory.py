"""Long-term memory (spec 4.5): findings history, developer feedback, runs and overrides.

CosmosMemory  -> Azure Cosmos DB (NoSQL) containers partitioned by repository.
LocalMemory   -> JSON files under CG_DATA_DIR (development / tests).
Semantic memory of confirmed findings lives in `similar_findings` (Azure AI Search
index when configured, token-overlap similarity locally).
"""
from __future__ import annotations

import json
import re
import threading
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

from .config import get_settings
from .logging import get_logger
from .models import Feedback, utcnow

log = get_logger("memory")
CONTAINERS = {"findings": "/repo", "feedback": "/repo", "runs": "/repo", "overrides": "/repo",
              "deliveries": "/id"}


def repo_key(repo: str) -> str:
    """Partition key: normalised repository identity."""
    r = repo.strip().rstrip("/").removesuffix(".git")
    r = re.sub(r"^https?://(www\.)?github\.com/", "", r)
    return r.replace("\\", "/")


class MemoryStore(Protocol):
    def save_findings(self, repo: str, scan_id: str, findings: list[dict]) -> None: ...
    def latest_findings(self, repo: str) -> list[dict]: ...
    def add_feedback(self, fb: Feedback) -> None: ...
    def feedback(self, repo: str) -> list[dict]: ...
    def save_run(self, run: dict) -> None: ...
    def get_run(self, scan_id: str) -> dict | None: ...
    def save_override(self, repo: str, record: dict) -> None: ...
    def seen_delivery(self, delivery_id: str) -> bool: ...
    def list_items(self, container: str, limit: int = 50) -> list[dict]: ...


class LocalMemory:
    def __init__(self, root: str) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _path(self, container: str) -> Path:
        return self.root / f"{container}.json"

    def _load(self, container: str) -> list[dict]:
        p = self._path(container)
        return json.loads(p.read_text()) if p.exists() else []

    def _save(self, container: str, items: list[dict]) -> None:
        tmp = self._path(container).with_suffix(".tmp")
        tmp.write_text(json.dumps(items, indent=1, default=str))
        tmp.replace(self._path(container))

    def _upsert(self, container: str, item: dict) -> None:
        with self._lock:
            items = [i for i in self._load(container) if i.get("id") != item["id"]]
            items.append(item)
            self._save(container, items)

    def save_findings(self, repo: str, scan_id: str, findings: list[dict]) -> None:
        self._upsert("findings", {"id": scan_id, "repo": repo_key(repo), "scan_id": scan_id,
                                  "created": utcnow(), "findings": findings})

    def latest_findings(self, repo: str) -> list[dict]:
        docs = [d for d in self._load("findings") if d["repo"] == repo_key(repo)]
        return sorted(docs, key=lambda d: d["created"])[-1]["findings"] if docs else []

    def add_feedback(self, fb: Feedback) -> None:
        self._upsert("feedback", {"id": f"{repo_key(fb.repo)}:{fb.fingerprint}",
                                  **fb.model_dump(), "repo": repo_key(fb.repo)})

    def feedback(self, repo: str) -> list[dict]:
        return [d for d in self._load("feedback") if d["repo"] == repo_key(repo)]

    def save_run(self, run: dict) -> None:
        self._upsert("runs", {**run, "id": run["scan_id"], "repo": repo_key(run.get("repo", ""))})

    def get_run(self, scan_id: str) -> dict | None:
        return next((r for r in self._load("runs") if r["id"] == scan_id), None)

    def save_override(self, repo: str, record: dict) -> None:
        self._upsert("overrides", {"id": f"{record['scan_id']}:{record['timestamp']}",
                                   "repo": repo_key(repo), **record})

    def seen_delivery(self, delivery_id: str) -> bool:
        with self._lock:
            items = self._load("deliveries")
            if any(i["id"] == delivery_id for i in items):
                return True
            items = (items + [{"id": delivery_id, "ts": utcnow()}])[-2000:]
            self._save("deliveries", items)
            return False


    def list_items(self, container: str, limit: int = 50) -> list[dict]:
        """Newest first; used by the dashboard (runs, feedback, overrides)."""
        items = self._load(container)
        key = lambda d: d.get("updated") or d.get("timestamp") or d.get("created") or ""  # noqa: E731
        return sorted(items, key=key, reverse=True)[:limit]


class CosmosMemory:  # pragma: no cover - exercised against Azure
    def __init__(self, endpoint: str, database: str) -> None:
        from azure.cosmos import CosmosClient, PartitionKey

        from .azure_auth import cosmos_credential

        client = CosmosClient(endpoint, credential=cosmos_credential())
        db = client.create_database_if_not_exists(database)
        self.c = {name: db.create_container_if_not_exists(name, PartitionKey(path=pk))
                  for name, pk in CONTAINERS.items()}

    def save_findings(self, repo: str, scan_id: str, findings: list[dict]) -> None:
        self.c["findings"].upsert_item({"id": scan_id, "repo": repo_key(repo), "scan_id": scan_id,
                                        "created": utcnow(), "findings": findings})

    def latest_findings(self, repo: str) -> list[dict]:
        q = "SELECT TOP 1 * FROM c WHERE c.repo = @r ORDER BY c.created DESC"
        items = list(self.c["findings"].query_items(q, parameters=[{"name": "@r", "value": repo_key(repo)}],
                                                    partition_key=repo_key(repo)))
        return items[0]["findings"] if items else []

    def add_feedback(self, fb: Feedback) -> None:
        self.c["feedback"].upsert_item({"id": f"{repo_key(fb.repo)}:{fb.fingerprint}".replace("/", "|"),
                                        **fb.model_dump(), "repo": repo_key(fb.repo)})

    def feedback(self, repo: str) -> list[dict]:
        return list(self.c["feedback"].query_items("SELECT * FROM c", partition_key=repo_key(repo)))

    def save_run(self, run: dict) -> None:
        self.c["runs"].upsert_item({**run, "id": run["scan_id"], "repo": repo_key(run.get("repo", ""))})

    def get_run(self, scan_id: str) -> dict | None:
        items = list(self.c["runs"].query_items(
            "SELECT * FROM c WHERE c.id = @id", parameters=[{"name": "@id", "value": scan_id}],
            enable_cross_partition_query=True))
        return items[0] if items else None

    def save_override(self, repo: str, record: dict) -> None:
        self.c["overrides"].upsert_item({"id": f"{record['scan_id']}:{record['timestamp']}",
                                         "repo": repo_key(repo), **record})

    def list_items(self, container: str, limit: int = 50) -> list[dict]:
        order = {"runs": "c.updated", "feedback": "c.timestamp", "overrides": "c.timestamp"}.get(container, "c._ts")
        q = f"SELECT TOP {int(limit)} * FROM c ORDER BY {order} DESC"  # noqa: S608 - allow-listed field, int limit
        return list(self.c[container].query_items(q, enable_cross_partition_query=True))

    def seen_delivery(self, delivery_id: str) -> bool:
        from azure.cosmos.exceptions import CosmosResourceExistsError

        try:
            self.c["deliveries"].create_item({"id": delivery_id, "ts": utcnow(), "ttl": 7 * 86400})
            return False
        except CosmosResourceExistsError:
            return True


@lru_cache(maxsize=1)
def get_memory() -> Any:
    s = get_settings()
    if s.cosmos_endpoint:
        return CosmosMemory(s.cosmos_endpoint, s.cosmos_db)
    return LocalMemory(s.data_dir)


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-zA-Z_]{3,}", text.lower()))


def similar_findings(repo: str, finding: dict, threshold: float = 0.6) -> list[dict]:
    """Semantic-memory lookup: previously confirmed findings that look like this one."""
    prev = [f for f in get_memory().latest_findings(repo) if f.get("validated")]
    target = _tokens(finding.get("evidence", "") + " " + (finding.get("cwe") or ""))
    out = []
    for p in prev:
        other = _tokens(p.get("evidence", "") + " " + (p.get("cwe") or ""))
        if target and other and len(target & other) / len(target | other) >= threshold:
            out.append(p)
    return out
