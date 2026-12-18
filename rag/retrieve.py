"""Phase 4: retrieve(query, language, k) - hybrid search over the knowledge base.

Azure AI Search (keyword + vector hybrid, metadata filters) when SEARCH_ENDPOINT is set;
otherwise an in-memory BM25 over the same chunks so the system works offline.
Every passage carries its source for citation.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from functools import lru_cache

from common.config import get_settings

from .ingest import INDEX_DIR, build_chunks

TOKEN = re.compile(r"[a-z0-9]+(?:-[0-9]+)?")
STOP = set("the a an and or of to in for is are be with on by as it this that use using how should what when "
           "do does can from into not no".split())


def _tok(text: str) -> list[str]:
    return [t for t in TOKEN.findall(text.lower()) if t not in STOP]


class _BM25:
    def __init__(self, docs: list[dict], k1: float = 1.5, b: float = 0.75) -> None:
        self.docs = docs
        self.tf = [Counter(_tok(d["content"] + " " + d.get("cwe_id", "") + " " + d.get("topic", ""))) for d in docs]
        self.len = [sum(t.values()) for t in self.tf]
        self.avg = sum(self.len) / max(len(self.len), 1)
        df = Counter(term for t in self.tf for term in t)
        n = len(docs)
        self.idf = {term: math.log(1 + (n - c + 0.5) / (c + 0.5)) for term, c in df.items()}
        self.k1, self.b = k1, b

    def score(self, q: list[str], i: int) -> float:
        tf, s = self.tf[i], 0.0
        for term in q:
            if term in tf:
                f = tf[term]
                s += self.idf[term] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * self.len[i] / self.avg))
        return s


@lru_cache(maxsize=1)
def _local_index() -> _BM25:
    p = INDEX_DIR / "chunks.json"
    docs = json.loads(p.read_text()) if p.exists() else build_chunks()
    return _BM25(docs)


def _fmt(doc: dict, score: float) -> dict:
    return {k: doc.get(k, "") for k in ("id", "title", "content", "source", "cwe_id", "owasp_id", "rule_id",
                                        "language", "mandatory")} | {"score": round(score, 3)}


def retrieve(query: str, language: str | None = None, k: int | None = None, cwe: str | None = None) -> list[dict]:
    s = get_settings()
    k = k or s.rag_top_k
    if s.search_endpoint:
        return _azure(query, language, k, cwe)
    idx = _local_index()
    q = _tok(query + (f" {cwe}" if cwe else ""))
    scored = []
    for i, d in enumerate(idx.docs):
        if language and d.get("language") not in (language, "any"):
            continue
        sc = idx.score(q, i)
        if cwe and d.get("cwe_id") == cwe:
            sc *= 1.6  # metadata boost, equivalent to a filter-weighted hybrid query
        if sc > 0:
            scored.append((sc, d))
    scored.sort(key=lambda x: -x[0])
    return [_fmt(d, sc) for sc, d in scored[:k]]


def _azure(query: str, language: str | None, k: int, cwe: str | None) -> list[dict]:  # pragma: no cover
    from azure.search.documents import SearchClient
    from azure.search.documents.models import VectorizedQuery

    from common.azure_auth import search_credential
    from common.llm import get_embeddings

    s = get_settings()
    client = SearchClient(s.search_endpoint, s.search_index, search_credential())
    vec = get_embeddings().embed_query(query)
    filters = []
    if language:
        filters.append(f"(language eq '{language}' or language eq 'any')")
    if cwe and re.fullmatch(r"CWE-\d+", cwe):
        filters.append(f"(cwe_id eq '{cwe}' or cwe_id eq '')")
    results = client.search(
        search_text=query, top=k, filter=" and ".join(filters) or None,
        vector_queries=[VectorizedQuery(vector=vec, k_nearest_neighbors=k, fields="content_vector")],
        select=["id", "title", "content", "source", "cwe_id", "owasp_id", "rule_id", "language", "mandatory"])
    return [_fmt(r, r["@search.score"]) for r in results]


def format_passages(passages: list[dict]) -> str:
    return "\n\n".join(f"[{i}] {p['title']} (source: {p['source']})\n{p['content'][:900]}"
                       for i, p in enumerate(passages, 1))
