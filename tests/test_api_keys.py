from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from neatsprint_lib.errors import ApiError

from neatsprint_iam.api.api_keys import _status
from neatsprint_iam.db.models import ApiKey
from neatsprint_iam.services.api_keys import (
    KEY_PREFIX,
    PREFIX_LENGTH,
    generate_key,
    hash_key,
    validate_scopes,
)


def test_generate_key_is_unique_and_hashed() -> None:
    first, first_hash, first_prefix = generate_key()
    second, second_hash, _ = generate_key()

    assert first.startswith(KEY_PREFIX)
    assert first != second
    assert first_hash != second_hash
    assert first_hash == hash_key(first)
    assert len(first_hash) == 64
    assert len(first_prefix) == PREFIX_LENGTH
    assert first_prefix == first[:PREFIX_LENGTH]
    assert first not in {first_hash, first_prefix}


def test_validate_scopes_sorts_and_deduplicates() -> None:
    permitted = {"task:item:view", "task:project:view"}

    assert validate_scopes(
        ["task:project:view", "task:item:view", "task:item:view"], permitted
    ) == ["task:item:view", "task:project:view"]


def test_validate_scopes_rejects_empty_unknown_and_reserved() -> None:
    with pytest.raises(ApiError) as empty:
        validate_scopes([], {"task:item:view"})
    assert empty.value.status == 422

    with pytest.raises(ApiError) as unknown:
        validate_scopes(["task:nope:view"], {"task:nope:view"})
    assert unknown.value.status == 422

    with pytest.raises(ApiError) as reserved:
        validate_scopes(["core:apikey:manage"], {"core:apikey:manage"})
    assert reserved.value.code == "validation_failed"


def test_validate_scopes_enforces_the_creators_permissions() -> None:
    with pytest.raises(ApiError) as denied:
        validate_scopes(["core:tenant:update"], {"task:item:view"})
    assert denied.value.status == 403
    assert denied.value.code == "permission_denied"


def test_key_status_reflects_revocation_and_expiry() -> None:
    now = datetime.now(tz=UTC)
    base = {
        "id": None,
        "tenant_id": None,
        "owner_id": None,
        "name": "CI",
        "key_hash": "a" * 64,
        "prefix": "ns_live_00000000",
        "scopes": ["task:item:view"],
    }
    active = ApiKey(**base, revoked_at=None, expires_at=now + timedelta(days=1))
    expired = ApiKey(**base, revoked_at=None, expires_at=now - timedelta(days=1))
    revoked = ApiKey(**base, revoked_at=now, expires_at=None)

    assert _status(active) == "ACTIVE"
    assert _status(expired) == "EXPIRED"
    assert _status(revoked) == "REVOKED"
