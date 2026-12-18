"""Signed, unguessable report links (so a GitHub check can link to the report without
exposing the API key)."""
from __future__ import annotations

import hashlib
import hmac

from common.config import get_settings


def _key() -> bytes:
    s = get_settings()
    return (s.a2a_shared_secret or s.api_key or "local-dev-only").encode()  # noqa: S105 - dev fallback; Azure sets both


def sign(scan_id: str) -> str:
    return hmac.new(_key(), scan_id.encode(), hashlib.sha256).hexdigest()[:32]


def verify(scan_id: str, sig: str) -> bool:
    return hmac.compare_digest(sign(scan_id), sig or "")


def report_link(scan_id: str, ext: str) -> str:
    return f"{get_settings().public_base_url.rstrip('/')}/reports/{scan_id}/report.{ext}?sig={sign(scan_id)}"
