"""Tenant API key generation, hashing and scope validation (P2-T14, ADR-029).

The plaintext bearer value is generated once and never stored: only its SHA-256 hash
and a short display prefix are persisted. Generation of a key is not the same as using
it; a key is exchanged for a short-lived access token by `POST /auth/api-key/exchange`.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Iterable

from neatsprint_lib.errors import ApiError

from neatsprint_iam.domain.permissions import PERMISSIONS

KEY_PREFIX = "ns_live_"
TOKEN_BYTES = 32
PREFIX_LENGTH = 20
# A key must not be able to mint more keys or reconfigure webhooks, or a leaked key
# could persist its own access.
RESERVED_SCOPES = frozenset({"core:apikey:manage", "core:webhook:manage"})
MAX_SCOPES = 64


def generate_key() -> tuple[str, str, str]:
    """Return ``(plaintext, sha256_hash, display_prefix)`` for a new API key."""
    raw = f"{KEY_PREFIX}{secrets.token_hex(4)}_{secrets.token_urlsafe(TOKEN_BYTES)}"
    return raw, hash_key(raw), raw[:PREFIX_LENGTH]


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def validate_scopes(
    requested: Iterable[str], permitted: Iterable[str]
) -> list[str]:
    """Validate that the requested scopes are real, allowed and held by the creator."""
    scopes = sorted({scope.strip() for scope in requested if scope.strip()})
    if not scopes:
        raise ApiError(422, "validation_failed", "Choose at least one scope.")
    if len(scopes) > MAX_SCOPES:
        raise ApiError(422, "validation_failed", "Too many scopes for one API key.")
    unknown = [scope for scope in scopes if scope not in PERMISSIONS]
    if unknown:
        raise ApiError(
            422,
            "validation_failed",
            f"Unknown scopes: {', '.join(unknown)}.",
        )
    reserved = [scope for scope in scopes if scope in RESERVED_SCOPES]
    if reserved:
        raise ApiError(
            422,
            "validation_failed",
            "API keys cannot manage integrations.",
        )
    allowed = set(permitted)
    denied = [scope for scope in scopes if scope not in allowed]
    if denied:
        raise ApiError(
            403,
            "permission_denied",
            f"You do not hold: {', '.join(denied)}.",
        )
    return scopes
