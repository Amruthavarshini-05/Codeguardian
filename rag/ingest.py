"""Phase 4: build the knowledge base.

    python -m rag.ingest --local     # chunk only -> rag/index/chunks.json (offline BM25)
    python -m rag.ingest --azure     # chunk + embed (Azure OpenAI) + upload to Azure AI Search

Chunks are heading-based sections; long sections are split into ~600-token windows with
~12% overlap. Metadata comes from the `<!-- meta: k=v; ... -->` line under each heading.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

DATA = Path(__file__).parent / "data"
INDEX_DIR = Path(__file__).parent / "index"
META_RE = re.compile(r"<!--\s*meta:(.*?)-->", re.S)
MAX_TOKENS, OVERLAP = 600, 0.12
FIELDS = ["source", "topic", "language", "cwe_id", "owasp_id", "rule_id", "mandatory", "severity_hint"]


def _approx_tokens(text: str) -> int:
    return int(len(text.split()) * 1.3)


def chunk_document(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    sections = re.split(r"(?m)^## ", text)
    chunks = []
    for sec in sections[1:]:
        title, _, body = sec.partition("\n")
        meta: dict[str, str] = {}
        m = META_RE.search(body)
        if m:
            for pair in m.group(1).split(";"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    meta[k.strip()] = v.strip()
            body = META_RE.sub("", body)
        body = body.strip()
        words = body.split()
        win = int(MAX_TOKENS / 1.3)
        step = max(1, int(win * (1 - OVERLAP)))
        windows = [" ".join(words[i:i + win]) for i in range(0, max(len(words), 1), step)] \
            if _approx_tokens(body) > MAX_TOKENS else [body]
        for n, w in enumerate(windows):
            cid = hashlib.sha1(f"{path.name}|{title}|{n}".encode(), usedforsecurity=False).hexdigest()[:16]
            chunks.append({
                "id": cid, "title": title.strip(), "content": f"{title.strip()}\n{w}",
                "doc": path.name,
                **{f: meta.get(f, "") for f in FIELDS},
                "language": meta.get("language", "any"),
                "mandatory": meta.get("mandatory", "false") == "true",
            })
    return chunks


def build_chunks() -> list[dict]:
    out: list[dict] = []
    for p in sorted(DATA.glob("*.md")):
        out += chunk_document(p)
    return out


def write_local(chunks: list[dict]) -> Path:
    INDEX_DIR.mkdir(exist_ok=True)
    p = INDEX_DIR / "chunks.json"
    p.write_text(json.dumps(chunks, indent=1))
    return p


def push_azure(chunks: list[dict]) -> None:  # pragma: no cover - needs Azure
    from azure.search.documents import SearchClient
    from azure.search.documents.indexes import SearchIndexClient
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SimpleField,
        VectorSearch,
        VectorSearchProfile,
    )

    from common.azure_auth import search_credential
    from common.config import get_settings
    from common.llm import get_embeddings

    s = get_settings()
    cred = search_credential()
    emb = get_embeddings()
    dims = len(emb.embed_query("dimension probe"))
    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True, vector_search_dimensions=dims, vector_search_profile_name="vprofile"),
        SimpleField(name="source", type=SearchFieldDataType.String),
        SimpleField(name="doc", type=SearchFieldDataType.String),
        SimpleField(name="topic", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="language", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="owasp_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="rule_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="severity_hint", type=SearchFieldDataType.String),
        SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
    ]
    index = SearchIndex(
        name=s.search_index, fields=fields,
        vector_search=VectorSearch(algorithms=[HnswAlgorithmConfiguration(name="hnsw")],
                                   profiles=[VectorSearchProfile(name="vprofile", algorithm_configuration_name="hnsw")]))
    SearchIndexClient(s.search_endpoint, cred).create_or_update_index(index)
    client = SearchClient(s.search_endpoint, s.search_index, cred)
    for i in range(0, len(chunks), 16):  # batch embeddings + uploads
        batch = chunks[i:i + 16]
        vectors = emb.embed_documents([c["content"] for c in batch])
        client.upload_documents([{**c, "content_vector": v} for c, v in zip(batch, vectors, strict=True)])
    print(f"uploaded {len(chunks)} chunks to {s.search_index} (dims={dims})")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--azure", action="store_true")
    ap.add_argument("--local", action="store_true")
    a = ap.parse_args()
    ch = build_chunks()
    print(f"{len(ch)} chunks -> {write_local(ch)}")
    if a.azure:
        push_azure(ch)
