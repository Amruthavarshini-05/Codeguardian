"""Credentials for Azure data planes.

Secretless first: when no key is configured, services use DefaultAzureCredential (managed
identity in Azure, `az login` locally). In subscriptions where you cannot create role
assignments (for example Contributor on a single resource group), set the *_KEY variables;
in Azure they come from Key Vault references, never from code or images.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

from .config import get_settings


@lru_cache(maxsize=1)
def default_credential() -> Any:
    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential()


def search_credential() -> Any:
    key = get_settings().search_api_key
    if key:
        from azure.core.credentials import AzureKeyCredential

        return AzureKeyCredential(key)
    return default_credential()


def cosmos_credential() -> Any:
    return get_settings().cosmos_key or default_credential()


def auth_mode() -> str:
    s = get_settings()
    keys = [k for k, v in {"aoai": s.aoai_api_key, "search": s.search_api_key, "cosmos": s.cosmos_key,
                           "blob": s.blob_connection_string}.items() if v]
    return f"keys({','.join(keys)})" if keys else "managed-identity"
