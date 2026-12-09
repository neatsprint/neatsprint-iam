"""Delivery of a notification to a user's registered devices (`P2-T10`).

Kept separate from the FCM transport so the event consumer stays small and this module can be
tested against a fake sender.
"""

from __future__ import annotations

import logging
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from neatsprint_iam.db.models import PushToken
from neatsprint_iam.services.push_sender import (
    FcmSender,
    PushDeliveryError,
    PushMessage,
    is_unregistered,
    load_service_account,
)
from neatsprint_iam.settings import Settings

logger = logging.getLogger(__name__)

FCM_PROVIDER = "FCM"

_senders: dict[str, FcmSender] = {}


class PushDelivery:
    """The result of one fan-out, useful for logs and tests."""

    def __init__(self, sent: int = 0, skipped: int = 0, removed: int = 0) -> None:
        self.sent = sent
        self.skipped = skipped
        self.removed = removed

    def __repr__(self) -> str:
        return f"PushDelivery(sent={self.sent}, skipped={self.skipped}, removed={self.removed})"


def sender_for(settings: Settings) -> FcmSender | None:
    """Cached sender, or `None` when credentials are absent (push stays disabled)."""
    account = load_service_account(settings.fcm_service_account_json)
    if account is None:
        return None
    key = f"{account.project_id}:{account.client_email}"
    sender = _senders.get(key)
    if sender is None:
        sender = FcmSender(account, timeout=settings.push_timeout_seconds)
        _senders[key] = sender
    return sender


def reset_senders() -> None:
    """Test helper: forget cached senders and their access tokens."""
    _senders.clear()


async def send_push_for_user(
    settings: Settings,
    session: AsyncSession,
    *,
    tenant_id: UUID,
    user_id: UUID,
    message: PushMessage,
) -> PushDelivery:
    """Push `message` to every FCM device registered by one user.

    Never raises: push is a best-effort channel like email, and a provider outage must not
    fail the event that triggered it.
    """
    result = PushDelivery()
    if not settings.push_enabled:
        logger.info("push_delivery_skipped", extra={"reason": "disabled"})
        return result
    sender = sender_for(settings)
    if sender is None:
        logger.info("push_delivery_skipped", extra={"reason": "no_credentials"})
        return result

    rows = list(
        (
            await session.execute(
                select(PushToken).where(
                    PushToken.tenant_id == tenant_id,
                    PushToken.user_id == user_id,
                    PushToken.provider == FCM_PROVIDER,
                )
            )
        ).scalars()
    )
    removed: list[PushToken] = []
    for row in rows:
        try:
            response = await sender.send(row.token, message)
        except (PushDeliveryError, httpx.HTTPError, ValueError):
            result.skipped += 1
            logger.warning("push_delivery_failed", extra={"reason": "transport"})
            continue
        if response.status_code < 300:
            result.sent += 1
        elif is_unregistered(response):
            removed.append(row)
            result.removed += 1
        else:
            result.skipped += 1
            logger.warning(
                "push_delivery_rejected",
                extra={"status": response.status_code},
            )
    for row in removed:
        await session.delete(row)
    if removed:
        await session.commit()
    return result
