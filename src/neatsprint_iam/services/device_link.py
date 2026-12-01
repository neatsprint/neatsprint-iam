"""Browser-mediated device linking for desktop sign-in (ADR-021).

A link lives in Redis for five minutes and holds **state only**: the PKCE challenge, the agent's
public key and request metadata. Access tokens are minted at exchange time and are never written
to Redis.

Redis keys:

- ``device-link:rec:{link_id}``   JSON record (TTL 300 s)
- ``device-link:code:{user_code}`` link id (TTL 300 s)
- ``device-link:claim:{link_id}``  ``APPROVED|DENIED:<user_id>:<tenant_id>`` (``SET NX`` wins)
- ``device-link:used:{link_id}``   single-use exchange marker
- ``device-link:fail:{link_id}``   failed verification counter
- ``device-link:nonce:{link_id}:{nonce}`` single-use proof nonce
- ``device-link:start:{ip}``       per-IP start budget
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
import string
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from neatsprint_lib.errors import ApiError
from neatsprint_lib.ids import new_id

USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 chars, no I/1/O/0
USER_CODE_LENGTH = 8
MAX_ATTEMPTS = 5
PLATFORMS = frozenset({"WINDOWS", "MACOS", "LINUX"})
_BASE64URL = frozenset(string.ascii_letters + string.digits + "-_")


def normalize_user_code(raw: str) -> str:
    """Accept ``k7np4q9m``, ``K7NP 4Q9M`` or ``K7NP-4Q9M`` and return the canonical form."""
    cleaned = "".join(character for character in raw.upper() if character.isalnum())
    if len(cleaned) != USER_CODE_LENGTH:
        raise ApiError(410, "device_link_expired", "This code is not valid.")
    return f"{cleaned[:4]}-{cleaned[4:]}"


def new_user_code() -> str:
    characters = "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(USER_CODE_LENGTH))
    return f"{characters[:4]}-{characters[4:]}"


def public_key_fingerprint(public_key_b64: str) -> str:
    """Validate the Ed25519 public key and return the 16-character fingerprint shown in the UI."""
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ApiError(422, "validation_failed", "The device public key is not valid.") from exc
    if len(raw) != 32:
        raise ApiError(422, "validation_failed", "The device public key is not valid.")
    return hashlib.sha256(raw).hexdigest()[:16]


def validate_code_challenge(challenge: str) -> None:
    if len(challenge) != 43 or any(character not in _BASE64URL for character in challenge):
        raise ApiError(422, "validation_failed", "The code challenge is not valid.")


def verify_verifier(verifier: str, challenge: str) -> bool:
    if not verifier or len(verifier) > 128:
        return False
    digest = hashlib.sha256(verifier.encode("utf-8")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return secrets.compare_digest(computed, challenge)


@dataclass(frozen=True)
class LinkRecord:
    link_id: str
    user_code: str
    device_name: str
    platform: str
    public_key: str
    public_key_fingerprint: str
    code_challenge: str
    created_at: str
    expires_at: float
    request_ip: str | None
    request_user_agent: str | None
    agent_version: str | None

    @property
    def expires_in(self) -> int:
        return max(0, int(self.expires_at - time.time()))

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, raw: str) -> LinkRecord:
        data: Any = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("device link record is not an object")
        return cls(**data)

    def public_payload(self) -> dict[str, Any]:
        return {
            "user_code": self.user_code,
            "device_name": self.device_name,
            "platform": self.platform,
            "agent_version": self.agent_version,
            "public_key_fingerprint": self.public_key_fingerprint,
            "request_ip": self.request_ip,
            "request_location": None,
            "requested_at": self.created_at,
            "expires_in": self.expires_in,
        }


def _record_key(link_id: str) -> str:
    return f"device-link:rec:{link_id}"


def _code_key(user_code: str) -> str:
    return f"device-link:code:{user_code}"


def _claim_key(link_id: str) -> str:
    return f"device-link:claim:{link_id}"


def _used_key(link_id: str) -> str:
    return f"device-link:used:{link_id}"


def _failure_key(link_id: str) -> str:
    return f"device-link:fail:{link_id}"


def _nonce_key(link_id: str, nonce: str) -> str:
    return f"device-link:nonce:{link_id}:{nonce}"


def _start_key(ip: str | None) -> str:
    return f"device-link:start:{ip or 'unknown'}"


async def create_link(
    redis: Any,
    *,
    device_name: str,
    platform: str,
    public_key: str,
    code_challenge: str,
    agent_version: str | None,
    ip: str | None,
    user_agent: str | None,
    ttl: int,
) -> LinkRecord:
    if platform not in PLATFORMS:
        raise ApiError(422, "validation_failed", "The platform is not supported.")
    fingerprint = public_key_fingerprint(public_key)
    validate_code_challenge(code_challenge)

    link_id = str(new_id())
    user_code = ""
    for _ in range(3):
        candidate = new_user_code()
        if await redis.set(_code_key(candidate), link_id, nx=True, ex=ttl):
            user_code = candidate
            break
    if not user_code:
        raise ApiError(503, "device_link_unavailable", "Could not allocate a sign-in code.")

    record = LinkRecord(
        link_id=link_id,
        user_code=user_code,
        device_name=device_name.strip(),
        platform=platform,
        public_key=public_key,
        public_key_fingerprint=fingerprint,
        code_challenge=code_challenge,
        created_at=datetime.now(tz=UTC).isoformat(),
        expires_at=time.time() + ttl,
        request_ip=ip,
        request_user_agent=user_agent,
        agent_version=agent_version,
    )
    await redis.set(_record_key(link_id), record.to_json(), ex=ttl)
    return record


async def load_by_id(redis: Any, link_id: str) -> LinkRecord | None:
    raw = await redis.get(_record_key(link_id))
    if not raw:
        return None
    try:
        return LinkRecord.from_json(raw)
    except (ValueError, TypeError):
        return None


async def link_id_for_code(redis: Any, user_code: str) -> str | None:
    value = await redis.get(_code_key(normalize_user_code(user_code)))
    return str(value) if value else None


async def decide(
    redis: Any,
    link_id: str,
    *,
    decision: str,
    user_id: str,
    tenant_id: str,
    ttl: int,
) -> None:
    """Record the first decision for a link; later decisions are rejected."""
    value = f"{decision}:{user_id}:{tenant_id}"
    if await redis.set(_claim_key(link_id), value, nx=True, ex=max(ttl, 1)):
        return
    raise ApiError(409, "device_link_state", "This sign-in request was already decided.")


async def read_decision(redis: Any, link_id: str) -> tuple[str, str, str] | None:
    raw = await redis.get(_claim_key(link_id))
    if not raw:
        return None
    parts = str(raw).split(":")
    if len(parts) != 3:
        return None
    return parts[0], parts[1], parts[2]


async def mark_consumed(redis: Any, link_id: str) -> bool:
    return bool(await redis.set(_used_key(link_id), "1", nx=True, ex=60))


async def release_consumed(redis: Any, link_id: str) -> None:
    await redis.delete(_used_key(link_id))


async def record_failure(redis: Any, link_id: str, ttl: int) -> int:
    attempts = int(await redis.incr(_failure_key(link_id)))
    if attempts == 1:
        await redis.expire(_failure_key(link_id), ttl)
    return attempts


async def destroy(redis: Any, record: LinkRecord) -> None:
    await redis.delete(
        _record_key(record.link_id),
        _code_key(record.user_code),
        _claim_key(record.link_id),
    )


async def consume_nonce(redis: Any, link_id: str, nonce: str, ttl: int) -> None:
    stored = await redis.set(_nonce_key(link_id, nonce), "1", nx=True, ex=ttl)
    if not stored:
        raise ApiError(401, "device_replay", "This device proof was already used.")


async def check_start_budget(redis: Any, ip: str | None, *, limit: int, ttl: int) -> None:
    key = _start_key(ip)
    count = int(await redis.incr(key))
    if count == 1:
        await redis.expire(key, ttl)
    if count > limit:
        raise ApiError(429, "rate_limited", "Too many sign-in requests. Try again later.")
