from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from neatsprint_iam.api.schemas import ProfileOut
from neatsprint_iam.services.accounts import compose_full_name, split_full_name


def test_split_full_name_handles_single_and_compound_names() -> None:
    assert split_full_name("Ada Lovelace") == ("Ada", "Lovelace")
    assert split_full_name("Mary Jane Watson") == ("Mary", "Jane Watson")
    assert split_full_name("Cher") == ("Cher", "")
    assert split_full_name("  Ada   Lovelace  ") == ("Ada", "Lovelace")
    assert split_full_name("") == ("", "")


def test_compose_full_name_trims_and_collapses_spaces() -> None:
    assert compose_full_name("  Ada ", "  Lovelace  ") == "Ada Lovelace"
    assert compose_full_name("Ada", "") == "Ada"
    assert compose_full_name("Mary", "Jane   Watson") == "Mary Jane Watson"


def test_split_and_compose_round_trip() -> None:
    for full_name in ("Ada Lovelace", "Cher", "Mary Jane Watson"):
        first, last = split_full_name(full_name)
        assert compose_full_name(first, last) == full_name


def test_profile_payload_exposes_avatar_url_only_when_set() -> None:
    user_id = uuid4()
    tenant_id = uuid4()
    base = {
        "id": user_id,
        "email": "ada@acme-labs.com",
        "full_name": "Ada Lovelace",
        "tenant_id": tenant_id,
        "status": "ACTIVE",
        "job_title": None,
        "timezone": "UTC",
        "locale": "en",
        "roles": ["MEMBER"],
        "permissions": [],
        "last_login_at": datetime.now(tz=UTC),
    }
    assert ProfileOut(**base).avatar_url is None
    url = f"/api/v1/iam/users/{user_id}/avatar"
    assert ProfileOut(**base, avatar_url=url).avatar_url == url
