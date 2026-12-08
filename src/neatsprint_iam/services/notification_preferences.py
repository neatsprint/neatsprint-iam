"""Notification type catalogue and preference resolution (P2-T17).

Missing rows fall back to the catalogue defaults, so the table only stores overrides and a
new notification type can ship without a data migration.
"""

from __future__ import annotations

from dataclasses import dataclass

from neatsprint_iam.db.models import NotificationPreference


@dataclass(frozen=True, slots=True)
class NotificationType:
    code: str
    label: str
    description: str
    in_app: bool
    email: bool


NOTIFICATION_TYPES: dict[str, NotificationType] = {
    "ITEM_ASSIGNED": NotificationType(
        code="ITEM_ASSIGNED",
        label="Work assigned to me",
        description="When a backlog item is assigned to you.",
        in_app=True,
        email=True,
    ),
}

CHANNELS = ("in_app", "email")


def catalogue() -> list[NotificationType]:
    return list(NOTIFICATION_TYPES.values())


def _defaults(type_code: str) -> NotificationType | None:
    return NOTIFICATION_TYPES.get(type_code)


def resolve(
    rows: list[NotificationPreference], type_code: str, channel: str
) -> bool:
    """Effective value for one channel, merging stored overrides with catalogue defaults.

    Unknown types and channels are treated as disabled so a typo cannot silently deliver.
    """
    definition = _defaults(type_code)
    if definition is None or channel not in CHANNELS:
        return False
    for row in rows:
        if row.type == type_code:
            return bool(getattr(row, channel))
    return bool(getattr(definition, channel))


def effective(rows: list[NotificationPreference]) -> list[dict[str, object]]:
    """All catalogue types with their effective values for the user."""
    stored = {row.type: row for row in rows}
    payload: list[dict[str, object]] = []
    for definition in NOTIFICATION_TYPES.values():
        row = stored.get(definition.code)
        payload.append(
            {
                "type": definition.code,
                "label": definition.label,
                "description": definition.description,
                "in_app": bool(row.in_app) if row is not None else definition.in_app,
                "email": bool(row.email) if row is not None else definition.email,
            }
        )
    return payload
