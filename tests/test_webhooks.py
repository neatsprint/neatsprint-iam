from __future__ import annotations

import hashlib
import hmac
from types import SimpleNamespace

import pytest
from neatsprint_lib.errors import ApiError

from neatsprint_iam.services.webhooks import (
    MAX_ATTEMPTS,
    RETRY_DELAYS_SECONDS,
    _fail,
    backoff_seconds,
    build_event_payload,
    is_blocked_address,
    signature,
    validate_event_types,
    validate_url,
)


def test_validate_url_accepts_absolute_http_urls() -> None:
    assert validate_url(" https://hooks.example.com/neatsprint ") == (
        "https://hooks.example.com/neatsprint"
    )
    for bad in (
        "hooks.example.com/path",
        "ftp://hooks.example.com",
        "https://user:pass@hooks.example.com",
        "http://",
    ):
        with pytest.raises(ApiError) as exc:
            validate_url(bad)
        assert exc.value.status == 422


def test_validate_event_types_sorts_and_rejects_unknown() -> None:
    assert validate_event_types(["item.created", "item.created", "sprint.completed"]) == [
        "item.created",
        "sprint.completed",
    ]
    with pytest.raises(ApiError):
        validate_event_types([])
    with pytest.raises(ApiError):
        validate_event_types(["item.exploded"])


def test_signature_is_hmac_sha256() -> None:
    body = b'{"type":"item.created"}'
    expected = hmac.new(b"secret", body, hashlib.sha256).hexdigest()

    assert signature("secret", body) == expected
    assert len(expected) == 64
    assert signature("secret", body) != signature("other", body)


def test_backoff_and_attempt_ceiling() -> None:
    assert backoff_seconds(1) == RETRY_DELAYS_SECONDS[0]
    assert backoff_seconds(2) == RETRY_DELAYS_SECONDS[1]
    assert backoff_seconds(MAX_ATTEMPTS) == RETRY_DELAYS_SECONDS[-1]
    assert backoff_seconds(99) == RETRY_DELAYS_SECONDS[-1]

    delivery = SimpleNamespace(attempts=0, status="PENDING", next_attempt_at=None, last_error=None)
    for attempt in range(1, MAX_ATTEMPTS):
        _fail(delivery, f"boom {attempt}")
        assert delivery.status == "PENDING"
        assert delivery.attempts == attempt
    _fail(delivery, "final")
    assert delivery.status == "FAILED"
    assert delivery.attempts == MAX_ATTEMPTS
    assert delivery.last_error == "final"


def test_private_and_loopback_addresses_are_blocked() -> None:
    for blocked in (
        "127.0.0.1",
        "10.1.2.3",
        "192.168.0.5",
        "169.254.169.254",
        "::1",
        "fd00::1",
        "0.0.0.0",  # noqa: S104 - asserting it is blocked
        "not-an-ip",
    ):
        assert is_blocked_address(blocked), blocked
    for public in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
        assert not is_blocked_address(public), public


def test_build_event_payload_wraps_the_outbox_fields() -> None:
    payload = build_event_payload(
        {
            "event_id": "018f0000-0000-7000-8000-000000000001",
            "event_type": "item.created",
            "occurred_at": "2026-12-08T10:00:00Z",
            "tenant_id": "018f0000-0000-7000-8000-000000000002",
            "actor_id": "018f0000-0000-7000-8000-000000000003",
            "aggregate_id": "018f0000-0000-7000-8000-000000000004",
            "event_version": "1",
            "data": '{"key":"AUTH-1"}',
        }
    )
    assert payload["type"] == "item.created"
    assert payload["data"] == {"key": "AUTH-1"}
    assert payload["actor_id"].endswith("0003")
