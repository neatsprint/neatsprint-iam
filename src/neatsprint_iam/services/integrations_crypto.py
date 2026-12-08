"""AES-256-GCM sealing for integration secrets (P2-T14, ADR-029)."""

from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from neatsprint_lib.errors import ApiError

NONCE_BYTES = 12
KEY_BYTES = 32


def _key(raw: str | None) -> bytes:
    if not raw:
        raise ApiError(
            503,
            "integration_unavailable",
            "Integration secrets are not configured.",
        )
    try:
        key = raw.encode() if len(raw) == KEY_BYTES else base64.urlsafe_b64decode(raw)
    except Exception as exc:  # noqa: BLE001 - configuration error
        raise ApiError(
            503, "integration_unavailable", "Integration secrets are not configured."
        ) from exc
    if len(key) != KEY_BYTES:
        raise ApiError(
            503, "integration_unavailable", "Integration secrets are not configured."
        )
    return key


def seal_secret(secret: str, key: str | None) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(_key(key)).encrypt(nonce, secret.encode(), None)
    return ciphertext, nonce


def unseal_secret(ciphertext: bytes, nonce: bytes, key: str | None) -> str:
    try:
        plaintext = AESGCM(_key(key)).decrypt(nonce, ciphertext, None)
    except ApiError:
        raise
    except Exception as exc:  # noqa: BLE001 - corrupt row or wrong key
        raise ApiError(
            503, "integration_unavailable", "The integration secret could not be read."
        ) from exc
    return plaintext.decode()
