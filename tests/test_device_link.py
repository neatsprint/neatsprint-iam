"""Unit tests for browser-mediated device linking (ADR-021)."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from neatsprint_lib.errors import ApiError

from neatsprint_iam.services.device_link import (
    check_start_budget,
    consume_nonce,
    create_link,
    decide,
    destroy,
    link_id_for_code,
    load_by_id,
    mark_consumed,
    normalize_user_code,
    public_key_fingerprint,
    read_decision,
    record_failure,
    verify_verifier,
)


class FakeRedis:
    """Minimal async Redis covering the device-link operations."""

    def __init__(self) -> None:
        self.data: dict[str, tuple[str, float | None]] = {}

    def _live(self, key: str) -> str | None:
        item = self.data.get(key)
        if item is None:
            return None
        value, expires = item
        if expires is not None and expires <= time.time():
            del self.data[key]
            return None
        return value

    async def get(self, key: str) -> str | None:
        return self._live(key)

    async def set(
        self, key: str, value: str, *, nx: bool = False, ex: int | None = None
    ) -> bool:
        if nx and self._live(key) is not None:
            return False
        self.data[key] = (str(value), time.time() + ex if ex else None)
        return True

    async def incr(self, key: str) -> int:
        current = self._live(key) or "0"
        expires = self.data[key][1] if key in self.data else None
        value = int(current) + 1
        self.data[key] = (str(value), expires)
        return value

    async def expire(self, key: str, seconds: int) -> bool:
        item = self.data.get(key)
        if item is None:
            return False
        self.data[key] = (item[0], time.time() + seconds)
        return True

    async def delete(self, *keys: str) -> int:
        removed = 0
        for key in keys:
            if self.data.pop(key, None) is not None:
                removed += 1
        return removed


def _public_key() -> str:
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode()


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


async def _record(redis: FakeRedis) -> tuple[object, str, str]:
    verifier, challenge = _pkce()
    record = await create_link(
        redis,
        device_name="  LAB-WS  ",
        platform="WINDOWS",
        public_key=_public_key(),
        code_challenge=challenge,
        agent_version="0.1.0",
        ip="203.0.113.10",
        user_agent="test-agent",
        ttl=300,
    )
    return record, verifier, challenge


def test_user_codes_are_normalised() -> None:
    assert normalize_user_code("k7np4q9m") == "K7NP-4Q9M"
    assert normalize_user_code("K7NP 4Q9M") == "K7NP-4Q9M"
    with pytest.raises(ApiError) as error:
        normalize_user_code("ABC")
    assert error.value.code == "device_link_expired"


def test_public_key_must_be_32_bytes() -> None:
    assert len(public_key_fingerprint(_public_key())) == 16
    with pytest.raises(ApiError) as error:
        public_key_fingerprint(base64.b64encode(b"too-short").decode())
    assert error.value.code == "validation_failed"


def test_verifier_matches_its_challenge() -> None:
    verifier, challenge = _pkce()
    assert verify_verifier(verifier, challenge)
    assert not verify_verifier("not-the-verifier", challenge)


async def test_link_round_trip() -> None:
    redis = FakeRedis()
    record, _, _ = await _record(redis)
    assert record.device_name == "LAB-WS"
    assert (
        await link_id_for_code(redis, record.user_code.replace("-", "").lower()) == record.link_id
    )
    assert await load_by_id(redis, record.link_id) == record


async def test_start_rejects_unknown_platform() -> None:
    redis = FakeRedis()
    _, challenge = _pkce()
    with pytest.raises(ApiError) as error:
        await create_link(
            redis,
            device_name="LAB",
            platform="BEOS",
            public_key=_public_key(),
            code_challenge=challenge,
            agent_version=None,
            ip=None,
            user_agent=None,
            ttl=300,
        )
    assert error.value.code == "validation_failed"


async def test_first_decision_wins() -> None:
    redis = FakeRedis()
    record, _, _ = await _record(redis)
    await decide(
        redis, record.link_id, decision="APPROVED", user_id="user-1", tenant_id="tenant-1", ttl=300
    )
    assert await read_decision(redis, record.link_id) == ("APPROVED", "user-1", "tenant-1")
    with pytest.raises(ApiError) as error:
        await decide(
            redis,
            record.link_id,
            decision="DENIED",
            user_id="user-2",
            tenant_id="tenant-1",
            ttl=300,
        )
    assert error.value.code == "device_link_state"


async def test_exchange_is_single_use() -> None:
    redis = FakeRedis()
    assert await mark_consumed(redis, "link-1")
    assert not await mark_consumed(redis, "link-1")


async def test_failed_attempts_destroy_the_link() -> None:
    redis = FakeRedis()
    record, _, _ = await _record(redis)
    attempts = [await record_failure(redis, record.link_id, 300) for _ in range(5)]
    assert attempts == [1, 2, 3, 4, 5]
    await destroy(redis, record)
    assert await load_by_id(redis, record.link_id) is None
    assert await link_id_for_code(redis, record.user_code) is None


async def test_nonce_is_single_use() -> None:
    redis = FakeRedis()
    await consume_nonce(redis, "link-1", "nonce-1", 120)
    with pytest.raises(ApiError) as error:
        await consume_nonce(redis, "link-1", "nonce-1", 120)
    assert error.value.code == "device_replay"


async def test_start_budget_is_per_ip() -> None:
    redis = FakeRedis()
    for _ in range(3):
        await check_start_budget(redis, "203.0.113.10", limit=3, ttl=300)
    with pytest.raises(ApiError) as error:
        await check_start_budget(redis, "203.0.113.10", limit=3, ttl=300)
    assert error.value.code == "rate_limited"
    await check_start_budget(redis, "198.51.100.4", limit=3, ttl=300)
