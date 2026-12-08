from __future__ import annotations

from types import SimpleNamespace

from neatsprint_iam.services.notification_preferences import (
    NOTIFICATION_TYPES,
    effective,
    resolve,
)


def test_defaults_apply_without_stored_rows() -> None:
    assert resolve([], "ITEM_ASSIGNED", "in_app") is True
    assert resolve([], "ITEM_ASSIGNED", "email") is True


def test_stored_row_overrides_one_channel() -> None:
    row = SimpleNamespace(type="ITEM_ASSIGNED", in_app=False, email=True)

    assert resolve([row], "ITEM_ASSIGNED", "in_app") is False
    assert resolve([row], "ITEM_ASSIGNED", "email") is True


def test_unknown_types_and_channels_are_disabled() -> None:
    assert resolve([], "NOT_A_TYPE", "in_app") is False
    assert resolve([], "ITEM_ASSIGNED", "sms") is False


def test_effective_merges_overrides_over_the_catalogue() -> None:
    row = SimpleNamespace(type="ITEM_ASSIGNED", in_app=False, email=False)

    payload = effective([row])
    assignment = next(item for item in payload if item["type"] == "ITEM_ASSIGNED")

    assert assignment["in_app"] is False
    assert assignment["email"] is False
    assert assignment["label"] == NOTIFICATION_TYPES["ITEM_ASSIGNED"].label
    assert len(payload) == len(NOTIFICATION_TYPES)
