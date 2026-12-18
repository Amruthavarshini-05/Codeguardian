"""Service-to-service authentication.

Internal A2A and MCP calls carry a short-lived signed token (HS256 JWT) whose audience is
the target service. The signing secret lives in Key Vault (A2A_SHARED_SECRET). Combined
with internal-only ingress in Container Apps, only the Orchestrator (and agents it
authorises) can call internal agents. For Entra ID tokens instead, swap `issue_token` /
`verify_token` for azure-identity tokens with an app-registration audience.
"""
from __future__ import annotations

import hashlib
import hmac
import time

import jwt

from .config import get_settings

ISSUER = "codeguardian"


def issue_token(audience: str, subject: str = "orchestrator", ttl: int = 300) -> str | None:
    secret = get_settings().a2a_shared_secret
    if not secret:
        return None
    now = int(time.time())
    return jwt.encode(
        {"iss": ISSUER, "sub": subject, "aud": audience, "iat": now, "exp": now + ttl},
        secret,
        algorithm="HS256",
    )


def verify_token(token: str | None, audience: str) -> bool:
    secret = get_settings().a2a_shared_secret
    if not secret:  # auth disabled for local development
        return True
    if not token:
        return False
    try:
        jwt.decode(token, secret, algorithms=["HS256"], audience=audience, issuer=ISSUER)
        return True
    except jwt.PyJWTError:
        return False


def verify_github_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    """X-Hub-Signature-256 check over the *raw* body, constant-time compare."""
    if not secret or not signature_header:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature_header, expected)
