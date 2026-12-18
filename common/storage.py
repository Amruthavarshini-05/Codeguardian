"""Report storage: Azure Blob Storage (managed identity) or a local folder."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from .config import get_settings

CONTENT_TYPES = {"html": "text/html", "pdf": "application/pdf", "json": "application/json"}


class LocalStorage:
    def __init__(self, root: str) -> None:
        self.root = Path(root) / "reports"
        self.root.mkdir(parents=True, exist_ok=True)

    def save(self, name: str, data: bytes) -> str:
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return str(p)

    def load(self, name: str) -> bytes | None:
        p = (self.root / name).resolve()
        if self.root.resolve() not in p.parents or not p.exists():
            return None
        return p.read_bytes()

    def list(self, prefix: str = "") -> list[str]:
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file()
                      and str(p.relative_to(self.root)).startswith(prefix))


class BlobStorage:  # pragma: no cover - exercised against Azure
    def __init__(self, account_url: str, container: str) -> None:
        from azure.storage.blob import BlobServiceClient

        conn = get_settings().blob_connection_string
        if conn:
            svc = BlobServiceClient.from_connection_string(conn)
        else:
            from .azure_auth import default_credential

            svc = BlobServiceClient(account_url, credential=default_credential())
        self.container = svc.get_container_client(container)
        if not self.container.exists():
            self.container.create_container()

    def save(self, name: str, data: bytes) -> str:
        from azure.storage.blob import ContentSettings

        ext = name.rsplit(".", 1)[-1]
        self.container.upload_blob(name, data, overwrite=True,
                                   content_settings=ContentSettings(content_type=CONTENT_TYPES.get(ext)))
        return f"{self.container.url}/{name}"

    def load(self, name: str) -> bytes | None:
        blob = self.container.get_blob_client(name)
        return blob.download_blob().readall() if blob.exists() else None

    def list(self, prefix: str = "") -> list[str]:
        return [b.name for b in self.container.list_blobs(name_starts_with=prefix)]


@lru_cache(maxsize=1)
def get_storage() -> Any:
    s = get_settings()
    if s.blob_account_url or s.blob_connection_string:
        return BlobStorage(s.blob_account_url, s.report_container)
    return LocalStorage(s.data_dir)
