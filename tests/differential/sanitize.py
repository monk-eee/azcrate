# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Mandatory sanitization for live Azure Container Registry (ACR) / OCI v2 wire captures."""

from __future__ import annotations

import json
import re
from typing import Any

ACR_HOST_RE = re.compile(r"[a-zA-Z0-9-]+\.azurecr\.io", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b"
)
BASIC_AUTH_RE = re.compile(r"Basic\s+[A-Za-z0-9+/=]{8,}", re.IGNORECASE)
BEARER_AUTH_RE = re.compile(r"Bearer\s+(?!realm=)[A-Za-z0-9._~+/-]+=*", re.IGNORECASE)

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("raw JWT token", JWT_RE),
    ("real ACR hostname", re.compile(r"(?<!<registry>)\.azurecr\.io", re.I)),
    ("raw Basic credential", BASIC_AUTH_RE),
    ("raw UUID", UUID_RE),
)


def sanitize_str(value: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Replaces ACR hostnames, JWTs, credentials, UUIDs, and timestamps with placeholders."""
    out = ACR_HOST_RE.sub("<registry>.azurecr.io", value)
    for secret in extra_secrets:
        if secret:
            out = out.replace(secret, "<redacted>")
    out = BASIC_AUTH_RE.sub("Basic <redacted>", out)
    out = JWT_RE.sub("<jwt>", out)
    out = BEARER_AUTH_RE.sub("Bearer <redacted>", out)
    out = ISO_TS_RE.sub("<timestamp>", out)
    out = UUID_RE.sub("<uuid>", out)
    return out


def sanitize_value(obj: Any, *, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively sanitizes a JSON-compatible capture before writing to disk."""
    if isinstance(obj, str):
        return sanitize_str(obj, extra_secrets=extra_secrets)
    if isinstance(obj, dict):
        return {
            k: sanitize_value(v, extra_secrets=extra_secrets)
            for k, v in sorted(obj.items())
        }
    if isinstance(obj, list):
        return [sanitize_value(item, extra_secrets=extra_secrets) for item in obj]
    return obj


def assert_sanitized(payload: Any, *, extra_secrets: tuple[str, ...] = ()) -> None:
    """Raises ValueError if any credential, JWT, UUID, or live ACR hostname survived sanitization."""
    rendered = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    for secret in extra_secrets:
        if secret and secret in rendered:
            raise ValueError("unsanitized explicit secret detected; refusing to emit artifact")
    for label, pattern in FORBIDDEN_PATTERNS:
        if pattern.search(rendered):
            raise ValueError(f"unsanitized {label} detected; refusing to emit artifact")
